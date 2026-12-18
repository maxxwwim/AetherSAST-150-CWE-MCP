use core_graph::dataflow::{
    DataflowEdge, DataflowGraph, SanitizerRule, SinkKind, SourceKind, SsaVar,
    TaintRuleSet, TaintSink, TaintSource, TaintStepKind,
};
use rayon::prelude::*;
use regex::Regex;
use std::collections::HashMap;
use std::sync::OnceLock;

macro_rules! static_regex {
    ($name:ident, $pattern:expr) => {
        fn $name() -> &'static Regex {
            static RE: OnceLock<Regex> = OnceLock::new();
            RE.get_or_init(|| Regex::new($pattern).expect("Invalid static regex"))
        }
    };
}

static_regex!(
    re_php_func_decl,
    r#"(?:public\s+|protected\s+|private\s+|static\s+)*function\s+([A-Za-z0-9_]+)\s*\(([^)]*)\)"#
);
static_regex!(
    re_js_func_decl,
    r#"(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s+([A-Za-z0-9_]+)\s*\(([^)]*)\)"#
);
static_regex!(
    re_js_arrow_decl,
    r#"(?:export\s+)?(?:const|let|var)\s+([A-Za-z0-9_]+)\s*=\s*(?:async\s*)?\(([^)]*)\)\s*=>"#
);
static_regex!(
    re_py_func_decl,
    r#"(?:async\s+)?def\s+([A-Za-z0-9_]+)\s*\(([^)]*)\)"#
);
static_regex!(
    re_rs_func_decl,
    r#"(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([a-zA-Z0-9_]+)\s*(?:<[^>]*>)?\s*\(([^)]*)\)"#
);
static_regex!(
    re_zig_func_decl,
    r#"(?:pub\s+)?(?:export\s+|extern\s+|inline\s+)?fn\s+([a-zA-Z0-9_]+)\s*(?:<[^>]*>)?\s*\(([^)]*)\)"#
);
static_regex!(
    re_cs_func_decl,
    r#"(?:(?:public|protected|private|internal|static|virtual|override|abstract|sealed|async|partial|extern)\s+)+(?:[A-Za-z0-9_<>\[\]?,\s]+\s+)+([A-Za-z0-9_]+)\s*(?:<[^>]*>)?\s*\(([^)]*)\)"#
);

static_regex!(
    re_php_var,
    r#"(\$[a-zA-Z_][a-zA-Z0-9_]*)"#
);
static_regex!(
    re_ident,
    r#"\b([a-zA-Z_][a-zA-Z0-9_]*)\b"#
);

static_regex!(
    re_php_assign,
    r#"(\$[a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*([^;]+);"#
);
static_regex!(
    re_general_assign,
    r#"(?:let|const|var)?\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*([^;]+);?"#
);

static_regex!(
    re_return_stmt,
    r#"return\s+([^;]+);?"#
);

static_regex!(
    re_call_expr,
    r#"([a-zA-Z0-9_.:->]+)\s*\(([^)]*)\)"#
);

/// Discovered Call Site during AST parsing
#[derive(Debug, Clone)]
struct CallSite {
    caller: String,
    callee: String,
    line: usize,
    arg_vars: Vec<SsaVar>,
    lhs_var: Option<SsaVar>,
}

/// Function signature metadata
#[derive(Debug, Clone)]
struct FunctionMeta {
    name: String,
    file_path: String,
    line: usize,
    params: Vec<String>,
    return_var: Option<SsaVar>,
}

#[derive(Default)]
struct LocalDfg<'a> {
    sanitizers: &'a [SanitizerRule],
    vars: Vec<SsaVar>,
    edges: Vec<DataflowEdge>,
    sources: Vec<TaintSource>,
    sinks: Vec<TaintSink>,
}

impl<'a> LocalDfg<'a> {
    fn new(sanitizers: &'a [SanitizerRule]) -> Self {
        Self {
            sanitizers,
            vars: Vec::new(),
            edges: Vec::new(),
            sources: Vec::new(),
            sinks: Vec::new(),
        }
    }

    fn add_var(&mut self, var: SsaVar) {
        self.vars.push(var);
    }

    fn add_edge(&mut self, edge: DataflowEdge) {
        self.edges.push(edge);
    }

    fn add_source(&mut self, source: TaintSource) {
        self.sources.push(source);
    }

    fn add_sink(&mut self, sink: TaintSink) {
        self.sinks.push(sink);
    }
}

/// Multi-language AST Taint & SSA Dataflow Extractor
pub struct TaintExtractor;

impl TaintExtractor {
    /// Extracts SSA DataflowGraph from a single source file.
    pub fn extract_from_source(
        file_path: &str,
        content: &str,
        custom_sanitizers: &[SanitizerRule],
    ) -> DataflowGraph {
        Self::extract_multi(&[(file_path, content)], custom_sanitizers)
    }

    /// Extracts SSA DataflowGraph across multiple files with cross-file inter-procedural linking.
    pub fn extract_multi(
        files: &[(&str, &str)],
        custom_sanitizers: &[SanitizerRule],
    ) -> DataflowGraph {
        let mut rule_set = TaintRuleSet::new();
        for r in custom_sanitizers {
            rule_set.add_sanitizer(r.clone());
        }
        Self::extract_multi_with_rules(files, &rule_set)
    }

    /// Extracts SSA DataflowGraph across multiple files using a full declarative [`TaintRuleSet`]
    /// (`taint_sources`, `taint_sinks`, and `sanitizers`).
    pub fn extract_multi_with_rules(
        files: &[(&str, &str)],
        rules: &TaintRuleSet,
    ) -> DataflowGraph {
        let mut dfg = DataflowGraph::new();
        dfg.apply_rule_set(rules);

        let sanitizers_ref = dfg.sanitizers.clone();

        // Pass 1: Parallel intra-procedural SSA extraction & def-use per file
        let per_file: Vec<(LocalDfg<'_>, Vec<(String, FunctionMeta)>, Vec<CallSite>)> = files
            .par_iter()
            .map(|&(file_path, content)| {
                let mut local_dfg = LocalDfg::new(&sanitizers_ref);
                let mut local_funcs = Vec::new();
                let mut local_calls = Vec::new();
                Self::extract_file_intra(
                    file_path,
                    content,
                    rules,
                    &mut local_dfg,
                    &mut local_funcs,
                    &mut local_calls,
                );
                (local_dfg, local_funcs, local_calls)
            })
            .collect();

        let mut functions: HashMap<String, FunctionMeta> = HashMap::new();
        let mut call_sites: Vec<CallSite> = Vec::new();
        for (local_dfg, local_funcs, local_calls) in per_file {
            for v in local_dfg.vars {
                dfg.add_var(v);
            }
            for e in local_dfg.edges {
                dfg.add_edge(e);
            }
            for s in local_dfg.sources {
                dfg.add_source(s);
            }
            for k in local_dfg.sinks {
                dfg.add_sink(k);
            }
            for (k, v) in local_funcs {
                functions.insert(k, v);
            }
            call_sites.extend(local_calls);
        }

        // Pass 2: Inter-procedural propagation (caller arguments -> callee params, return -> caller LHS)
        Self::link_inter_procedural(&mut dfg, &functions, &call_sites);

        dfg
    }

    /// Intra-procedural scan: extracts variables, versions, assignments, sources, and sinks within functions.
    fn extract_file_intra(
        file_path: &str,
        content: &str,
        rules: &TaintRuleSet,
        dfg: &mut LocalDfg<'_>,
        functions: &mut Vec<(String, FunctionMeta)>,
        call_sites: &mut Vec<CallSite>,
    ) {
        let is_php = file_path.ends_with(".php") || file_path.ends_with(".phtml");
        let is_sfc = file_path.ends_with(".svelte") || file_path.ends_with(".vue");
        let is_js = file_path.ends_with(".js")
            || file_path.ends_with(".ts")
            || file_path.ends_with(".jsx")
            || file_path.ends_with(".tsx")
            || is_sfc;
        let is_py = file_path.ends_with(".py");
        let is_rs = file_path.ends_with(".rs");
        let is_zig = file_path.ends_with(".zig");
        let is_cs = file_path.ends_with(".cs");

        let masked_sfc;
        let effective_content = if is_sfc {
            masked_sfc = security_linter::lexer::mask_literals(
                content,
                security_linter::lexer::Lang::CLike,
            );
            masked_sfc.as_str()
        } else {
            content
        };
        let lines: Vec<&str> = effective_content.lines().collect();

        let mut current_scope = "global".to_string();
        let mut scope_versions: HashMap<String, usize> = HashMap::new();
        let mut brace_depth: i32 = 0;
        let mut in_function = false;
        let mut in_sfc_script = !is_sfc;

        for (line_idx, raw_line) in lines.iter().enumerate() {
            let line_num = line_idx + 1;
            let trimmed = raw_line.trim();

            if is_sfc {
                if trimmed.starts_with("<script") {
                    in_sfc_script = true;
                    continue;
                }
                if trimmed.starts_with("</script") {
                    in_sfc_script = false;
                    continue;
                }
                if !in_sfc_script {
                    continue;
                }
            }

            if trimmed.is_empty()
                || trimmed.starts_with("//")
                || trimmed.starts_with('#')
                || trimmed.starts_with("/*")
                || trimmed.starts_with('*')
                || trimmed.starts_with('<')
            {
                continue;
            }

            // Track block depth
            let open_braces = trimmed.chars().filter(|&c| c == '{').count() as i32;
            let close_braces = trimmed.chars().filter(|&c| c == '}').count() as i32;
            brace_depth += open_braces - close_braces;

            // Detect Function Definition
            let mut detected_func = None;
            let mut func_params = Vec::new();

            if is_php {
                if let Some(caps) = re_php_func_decl().captures(trimmed) {
                    let fn_name = caps[1].to_string();
                    let raw_params = &caps[2];
                    for p_cap in re_php_var().captures_iter(raw_params) {
                        func_params.push(p_cap[1].to_string());
                    }
                    detected_func = Some(fn_name);
                }
            } else if is_js {
                if let Some(caps) = re_js_func_decl().captures(trimmed).or_else(|| re_js_arrow_decl().captures(trimmed)) {
                    let fn_name = caps[1].to_string();
                    for p in caps[2].split(',') {
                        let clean = p.trim().split(':').next().unwrap_or("").trim();
                        if !clean.is_empty() && clean != "this" {
                            func_params.push(clean.to_string());
                        }
                    }
                    detected_func = Some(fn_name);
                }
            } else if is_py {
                if let Some(caps) = re_py_func_decl().captures(trimmed) {
                    let fn_name = caps[1].to_string();
                    for p in caps[2].split(',') {
                        let clean = p.trim().split(':').next().unwrap_or("").split('=').next().unwrap_or("").trim();
                        if !clean.is_empty() && clean != "self" && clean != "cls" {
                            func_params.push(clean.to_string());
                        }
                    }
                    detected_func = Some(fn_name);
                }
            } else if is_rs {
                if let Some(caps) = re_rs_func_decl().captures(trimmed) {
                    let fn_name = caps[1].to_string();
                    for p in caps[2].split(',') {
                        let clean = p.trim().split(':').next().unwrap_or("").trim().trim_start_matches("mut ").trim();
                        if !clean.is_empty() && !clean.contains("self") {
                            func_params.push(clean.to_string());
                        }
                    }
                    detected_func = Some(fn_name);
                }
            } else if is_zig {
                if let Some(caps) = re_zig_func_decl().captures(trimmed) {
                    let fn_name = caps[1].to_string();
                    for p in caps[2].split(',') {
                        let clean = p.trim().split(':').next().unwrap_or("").trim();
                        if !clean.is_empty() && clean != "self" && !clean.contains("self") {
                            func_params.push(clean.to_string());
                        }
                    }
                    detected_func = Some(fn_name);
                }
            } else if is_cs {
                if let Some(caps) = re_cs_func_decl().captures(trimmed) {
                    let fn_name = caps[1].to_string();
                    for p in caps[2].split(',') {
                        let trimmed_p = p.trim();
                        let parts: Vec<&str> = trimmed_p.split_whitespace().collect();
                        if let Some(last_ident) = parts.last() {
                            let clean = last_ident.trim_start_matches('@').trim();
                            if !clean.is_empty() && clean != "this" {
                                func_params.push(clean.to_string());
                            }
                        }
                    }
                    detected_func = Some(fn_name);
                }
            }

            if let Some(fn_name) = detected_func {
                current_scope = fn_name.clone();
                scope_versions.clear();
                in_function = true;

                // Register parameters as SSA version 0
                for p in &func_params {
                    scope_versions.insert(p.clone(), 0);
                    let var = SsaVar::new(p.clone(), 0, current_scope.clone(), line_num).with_file(file_path);
                    dfg.add_var(var);
                }

                functions.push((
                    fn_name.clone(),
                    FunctionMeta {
                        name: fn_name,
                        file_path: file_path.to_string(),
                        line: line_num,
                        params: func_params,
                        return_var: None,
                    },
                ));
            }

            if !is_py && in_function && brace_depth <= 0 && (open_braces > 0 || close_braces > 0) {
                in_function = false;
                current_scope = "global".to_string();
            }

            // Detect Source (HTTP input, query params, LLM output, RAG context)
            let is_http_source = trimmed.contains("$_GET")
                || trimmed.contains("$_POST")
                || trimmed.contains("$_REQUEST")
                || trimmed.contains("$_COOKIE")
                || trimmed.contains("req.query")
                || trimmed.contains("req.body")
                || trimmed.contains("req.params")
                || trimmed.contains("request.args")
                || trimmed.contains("request.form");

            let is_llm_output_source = trimmed.contains("choices[0]")
                || trimmed.contains("completions.create(")
                || trimmed.contains("messages.create(")
                || trimmed.contains("generate_content(")
                || trimmed.contains("llm.invoke(")
                || trimmed.contains("model.generate(")
                || trimmed.contains("tool_call.arguments")
                || trimmed.contains("tool_calls[");

            let is_rag_source = trimmed.contains("similarity_search(")
                || trimmed.contains("retriever.invoke(")
                || trimmed.contains("retriever.get_relevant_documents(")
                || trimmed.contains("vector_store.search(");

            // Detect Assignment
            let mut assign_parsed: Option<(String, String)> = None;
            if is_php {
                if let Some(caps) = re_php_assign().captures(trimmed) {
                    assign_parsed = Some((caps[1].to_string(), caps[2].to_string()));
                }
            } else if let Some(caps) = re_general_assign().captures(trimmed) {
                let lhs = caps[1].to_string();
                if !lhs.is_empty() && lhs != "if" && lhs != "while" && lhs != "return" {
                    assign_parsed = Some((lhs, caps[2].to_string()));
                }
            }

            if let Some((lhs, rhs)) = assign_parsed {
                // Determine new SSA version for LHS
                let current_ver = scope_versions.get(&lhs).copied().unwrap_or(0);
                let new_ver = if scope_versions.contains_key(&lhs) {
                    current_ver + 1
                } else {
                    0
                };
                scope_versions.insert(lhs.clone(), new_ver);

                let lhs_var = SsaVar::new(lhs.clone(), new_ver, current_scope.clone(), line_num).with_file(file_path);
                dfg.add_var(lhs_var.clone());

                // If assignment RHS is an untrusted HTTP source
                if is_http_source {
                    let src_kind = if trimmed.contains("$_GET") || trimmed.contains("req.query") || trimmed.contains("request.args") {
                        SourceKind::HttpQueryParam
                    } else if trimmed.contains("$_POST") || trimmed.contains("req.body") || trimmed.contains("request.form") {
                        SourceKind::HttpBodyParam
                    } else {
                        SourceKind::HttpHeader
                    };

                    let source = TaintSource::new(lhs_var.clone(), src_kind, "*")
                        .with_description(format!("Source assignment at {}:{}", file_path, line_num));
                    dfg.add_source(source);
                } else if is_llm_output_source {
                    let source = TaintSource::new(lhs_var.clone(), SourceKind::LlmOutput, "*")
                        .with_description(format!(
                            "Untrusted LLM output assignment at {}:{}",
                            file_path, line_num
                        ));
                    dfg.add_source(source);
                } else if is_rag_source {
                    let source = TaintSource::new(lhs_var.clone(), SourceKind::RagContext, "*")
                        .with_description(format!(
                            "External RAG document retrieval at {}:{}",
                            file_path, line_num
                        ));
                    dfg.add_source(source);
                }

                // Declarative plugin taint_sources matching RHS or full line
                let matched_sources = rules.match_sources(&rhs, file_path);
                if !matched_sources.is_empty() {
                    for src_rule in matched_sources {
                        dfg.add_source(src_rule.to_taint_source(lhs_var.clone()));
                    }
                } else {
                    for src_rule in rules.match_sources(trimmed, file_path) {
                        dfg.add_source(src_rule.to_taint_source(lhs_var.clone()));
                    }
                }

                // Check if RHS is a sanitizer call
                let mut is_sanitizer_edge = false;
                let mut matched_sanitizer = None;
                for rule in dfg.sanitizers {
                    if rule.matches_for_path(&rhs, "*", file_path) {
                        is_sanitizer_edge = true;
                        matched_sanitizer = Some(rule.name.clone());
                        break;
                    }
                }

                // Extract variables used in RHS
                let rhs_vars = extract_vars_in_expr(&rhs, is_php, &scope_versions);

                for used_var_name in &rhs_vars {
                    if let Some(&used_ver) = scope_versions.get(used_var_name) {
                        let from_var = SsaVar::new(used_var_name.clone(), used_ver, current_scope.clone(), line_num)
                            .with_file(file_path);

                        let step_kind = if let Some(ref s_name) = matched_sanitizer {
                            TaintStepKind::SanitizerCall {
                                sanitizer_name: s_name.clone(),
                                cwe_targeted: "*".to_string(),
                            }
                        } else if rhs.contains('+') || rhs.contains('.') || rhs.contains(',') {
                            TaintStepKind::BinaryExpression
                        } else {
                            TaintStepKind::DirectAssignment
                        };

                        let edge = DataflowEdge {
                            from_var,
                            to_var: lhs_var.clone(),
                            step_kind,
                            line: line_num,
                            is_sanitizer: is_sanitizer_edge,
                            sanitizer_name: matched_sanitizer.clone(),
                            file_path: file_path.to_string(),
                            code_snippet: Some(trimmed.to_string()),
                        };
                        dfg.add_edge(edge);
                    }
                }

                // Check if RHS is an inter-procedural function call
                if let Some(call_cap) = re_call_expr().captures(&rhs) {
                    let callee = call_cap[1].split("::").last().unwrap_or(&call_cap[1]).split("->").last().unwrap_or(&call_cap[1]).trim().to_string();
                    let raw_args = &call_cap[2];
                    let mut arg_vars = Vec::new();
                    for a in extract_vars_in_expr(raw_args, is_php, &scope_versions) {
                        if let Some(&v) = scope_versions.get(&a) {
                            arg_vars.push(SsaVar::new(a, v, current_scope.clone(), line_num).with_file(file_path));
                        }
                    }

                    if !callee.is_empty() && callee != "query" && callee != "system" && callee != "exec" {
                        call_sites.push(CallSite {
                            caller: current_scope.clone(),
                            callee,
                            line: line_num,
                            arg_vars,
                            lhs_var: Some(lhs_var.clone()),
                        });
                    }
                }
            } else if let Some(call_cap) = re_call_expr().captures(trimmed) {
                // Statement function call without LHS assignment (e.g. `process($data);`)
                let callee = call_cap[1].split("::").last().unwrap_or(&call_cap[1]).split("->").last().unwrap_or(&call_cap[1]).trim().to_string();
                let raw_args = &call_cap[2];
                let mut arg_vars = Vec::new();
                for a in extract_vars_in_expr(raw_args, is_php, &scope_versions) {
                    if let Some(&v) = scope_versions.get(&a) {
                        arg_vars.push(SsaVar::new(a, v, current_scope.clone(), line_num).with_file(file_path));
                    }
                }

                if !callee.is_empty() && callee != "query" && callee != "system" && callee != "exec" {
                    call_sites.push(CallSite {
                        caller: current_scope.clone(),
                        callee,
                        line: line_num,
                        arg_vars,
                        lhs_var: None,
                    });
                }
            }

            // Detect Return statement
            if let Some(ret_cap) = re_return_stmt().captures(trimmed) {
                let ret_expr = ret_cap[1].trim();
                let ret_vars = extract_vars_in_expr(ret_expr, is_php, &scope_versions);
                if let Some(v_name) = ret_vars.first() {
                    if let Some(&v_ver) = scope_versions.get(v_name) {
                        let ret_var = SsaVar::new(v_name.clone(), v_ver, current_scope.clone(), line_num).with_file(file_path);
                        if let Some((_, f_meta)) = functions.iter_mut().rev().find(|(k, _)| k == &current_scope) {
                            f_meta.return_var = Some(ret_var);
                        }
                    }
                }
            }

            // Detect Sinks (CWE-89 SQLi, CWE-78 Command, CWE-79 XSS, CWE-22 Path + declarative plugin sinks)
            Self::detect_sinks_on_line(
                trimmed,
                line_num,
                file_path,
                &current_scope,
                &scope_versions,
                is_php,
                rules,
                dfg,
            );
        }
    }

    /// Detects sink calls on a line and registers TaintSink records
    #[allow(clippy::too_many_arguments)]
    fn detect_sinks_on_line(
        trimmed: &str,
        line_num: usize,
        file_path: &str,
        scope: &str,
        scope_versions: &HashMap<String, usize>,
        is_php: bool,
        rules: &TaintRuleSet,
        dfg: &mut LocalDfg<'_>,
    ) {
        let is_fn_decl = trimmed.starts_with("fn ")
            || trimmed.starts_with("pub fn ")
            || trimmed.starts_with("pub async fn ")
            || trimmed.starts_with("async fn ")
            || trimmed.starts_with("def ")
            || trimmed.starts_with("async def ")
            || trimmed.starts_with("function ")
            || trimmed.starts_with("export function ");

        if !is_fn_decl && !rules.sinks.is_empty() {
            let matched_sinks = rules.match_sinks(trimmed, file_path);
            if !matched_sinks.is_empty() {
                let used_vars = extract_vars_in_expr(trimmed, is_php, scope_versions);
                for sink_rule in matched_sinks {
                    for v in &used_vars {
                        if let Some(&ver) = scope_versions.get(v) {
                            let var = SsaVar::new(v.clone(), ver, scope.to_string(), line_num)
                                .with_file(file_path);
                            dfg.add_sink(sink_rule.to_taint_sink(var));
                        }
                    }
                }
            }
        }
        // 1. CWE-89 SQL Injection Sinks
        let is_sqli_sink = trimmed.contains("query(")
            || trimmed.contains("execute(")
            || trimmed.contains("mysqli_query(")
            || trimmed.contains("->query(")
            || trimmed.contains("->execute(")
            || trimmed.contains("raw_query(");

        if is_sqli_sink {
            let used_vars = extract_vars_in_expr(trimmed, is_php, scope_versions);
            for v in used_vars {
                if let Some(&ver) = scope_versions.get(&v) {
                    let var = SsaVar::new(v.clone(), ver, scope.to_string(), line_num).with_file(file_path);
                    let sink = TaintSink::new(var, SinkKind::SqlExecution, "CWE-89")
                        .with_rule("CWE-89-SQL-INJECTION", "CRITICAL")
                        .with_description(format!("SQL execution at {}:{}", file_path, line_num));
                    dfg.add_sink(sink);
                }
            }
        }

        // 2. CWE-78 Command Injection Sinks
        let is_cmd_sink = trimmed.contains("system(")
            || (trimmed.contains("exec(") && !trimmed.contains("->exec(") && !trimmed.contains("::exec("))
            || (trimmed.contains("passthru(") && !trimmed.contains("->passthru(") && !trimmed.contains("::passthru("))
            || (trimmed.contains("shell_exec(") && !trimmed.contains("->shell_exec(") && !trimmed.contains("::shell_exec("))
            || (trimmed.contains("popen(") && !trimmed.contains("->popen(") && !trimmed.contains("::popen("))
            || trimmed.contains("child_process.exec(")
            || trimmed.contains("Command::new(")
            || trimmed.contains("Process.Start(")
            || trimmed.contains("std.process.Child.run(");

        if is_cmd_sink && !trimmed.starts_with("function") {
            let used_vars = extract_vars_in_expr(trimmed, is_php, scope_versions);
            for v in used_vars {
                if let Some(&ver) = scope_versions.get(&v) {
                    let var = SsaVar::new(v.clone(), ver, scope.to_string(), line_num).with_file(file_path);
                    let sink = TaintSink::new(var, SinkKind::CommandExecution, "CWE-78")
                        .with_rule("CWE-78-COMMAND-INJECTION", "CRITICAL")
                        .with_description(format!("Command execution at {}:{}", file_path, line_num));
                    dfg.add_sink(sink);
                }
            }
        }

        // 3. CWE-79 XSS Sinks
        let is_xss_sink = trimmed.starts_with("echo ")
            || trimmed.starts_with("print ")
            || trimmed.contains("innerHTML =")
            || trimmed.contains("res.send(")
            || trimmed.contains("Response.Write(");

        if is_xss_sink {
            let used_vars = extract_vars_in_expr(trimmed, is_php, scope_versions);
            for v in used_vars {
                if let Some(&ver) = scope_versions.get(&v) {
                    let var = SsaVar::new(v.clone(), ver, scope.to_string(), line_num).with_file(file_path);
                    let sink = TaintSink::new(var, SinkKind::HtmlRender, "CWE-79")
                        .with_rule("CWE-79-XSS", "HIGH")
                        .with_description(format!("Unescaped HTML render at {}:{}", file_path, line_num));
                    dfg.add_sink(sink);
                }
            }
        }

        // 4. CWE-22 Path Traversal Sinks
        let is_path_sink = trimmed.contains("file_get_contents(")
            || trimmed.contains("readfile(")
            || (trimmed.contains("include ") && !trimmed.contains("class "))
            || (trimmed.contains("require ") && !trimmed.contains("class "))
            || trimmed.contains("fs.readFile(")
            || trimmed.contains("File.Open(")
            || trimmed.contains("File.ReadAllText(")
            || trimmed.contains("std.fs.cwd().openFile(")
            || trimmed.contains("open(");

        if is_path_sink {
            let used_vars = extract_vars_in_expr(trimmed, is_php, scope_versions);
            for v in used_vars {
                if let Some(&ver) = scope_versions.get(&v) {
                    let var = SsaVar::new(v.clone(), ver, scope.to_string(), line_num).with_file(file_path);
                    let sink = TaintSink::new(var, SinkKind::FileAccess, "CWE-22")
                        .with_rule("CWE-22-PATH-TRAVERSAL", "HIGH")
                        .with_description(format!("File access at {}:{}", file_path, line_num));
                    dfg.add_sink(sink);
                }
            }
        }

        // 5. OWASP LLM01 / CWE-77 Prompt Injection Sinks
        let is_llm_prompt_sink = trimmed.contains("completions.create(")
            || trimmed.contains("messages.create(")
            || trimmed.contains("generate_content(")
            || trimmed.contains("llm.invoke(")
            || (trimmed.contains("system_prompt") && trimmed.contains('='))
            || (trimmed.contains("system_instruction") && trimmed.contains('='));

        if is_llm_prompt_sink && !is_fn_decl {
            // Inspect only RHS of an assignment so the LHS receiving LLM output is never treated as a prompt input
            let sink_expr = trimmed
                .split_once('=')
                .map(|(_, rhs)| rhs)
                .unwrap_or(trimmed);
            let used_vars = extract_vars_in_expr(sink_expr, is_php, scope_versions);
            for v in used_vars {
                if let Some(&ver) = scope_versions.get(&v) {
                    let var = SsaVar::new(v.clone(), ver, scope.to_string(), line_num).with_file(file_path);
                    let sink = TaintSink::new(var, SinkKind::LlmPrompt, "CWE-77")
                        .with_rule("AETHER-AI-PROMPT-INJECTION-TAINT", "CRITICAL")
                        .with_description(format!(
                            "Untrusted data flowing into LLM prompt sink at {}:{}",
                            file_path, line_num
                        ));
                    dfg.add_sink(sink);
                }
            }
        }
    }

    /// Links call sites across functions (Inter-procedural propagation)
    fn link_inter_procedural(
        dfg: &mut DataflowGraph,
        functions: &HashMap<String, FunctionMeta>,
        call_sites: &[CallSite],
    ) {
        let mut shortcuts_by_line: HashMap<usize, Vec<(SsaVar, SsaVar)>> = HashMap::new();
        let mut pending_edges: Vec<DataflowEdge> = Vec::new();

        for call in call_sites {
            if let Some(target_meta) = functions.get(&call.callee) {
                // Link Caller arguments -> Callee parameters
                for (arg_idx, arg_var) in call.arg_vars.iter().enumerate() {
                    if arg_idx < target_meta.params.len() {
                        let param_name = &target_meta.params[arg_idx];
                        let param_var = SsaVar::new(
                            param_name.clone(),
                            0, // Initial parameter version in callee
                            target_meta.name.clone(),
                            target_meta.line,
                        )
                        .with_file(&target_meta.file_path);

                        let edge = DataflowEdge {
                            from_var: arg_var.clone(),
                            to_var: param_var,
                            step_kind: TaintStepKind::CallArgumentPassing {
                                caller_function: call.caller.clone(),
                                callee_function: target_meta.name.clone(),
                                arg_index: arg_idx,
                                param_name: param_name.clone(),
                            },
                            line: call.line,
                            is_sanitizer: false,
                            sanitizer_name: None,
                            file_path: target_meta.file_path.clone(),
                            code_snippet: Some(format!(
                                "{}({}) -> param {}",
                                target_meta.name, arg_var.display_id(), param_name
                            )),
                        };
                        pending_edges.push(edge);
                    }
                }

                // Link Callee return value -> Caller LHS variable
                if let Some(ref lhs_var) = call.lhs_var {
                    if let Some(ref ret_var) = target_meta.return_var {
                        // Mark direct intra-procedural shortcut edges (arg -> lhs_var) on this call line
                        // for batch removal so taint flows accurately through the callee body.
                        if !call.arg_vars.is_empty() {
                            let entry = shortcuts_by_line.entry(call.line).or_default();
                            for av in &call.arg_vars {
                                entry.push((lhs_var.clone(), av.clone()));
                            }
                        }

                        let edge = DataflowEdge {
                            from_var: ret_var.clone(),
                            to_var: lhs_var.clone(),
                            step_kind: TaintStepKind::CallReturnPassing {
                                caller_function: call.caller.clone(),
                                callee_function: target_meta.name.clone(),
                            },
                            line: call.line,
                            is_sanitizer: false,
                            sanitizer_name: None,
                            file_path: target_meta.file_path.clone(),
                            code_snippet: Some(format!(
                                "return {} -> {}",
                                ret_var.display_id(),
                                lhs_var.display_id()
                            )),
                        };
                        pending_edges.push(edge);
                    }
                }
            }
        }

        if !shortcuts_by_line.is_empty() {
            dfg.edges.retain(|e| {
                if e.is_sanitizer {
                    return true;
                }
                if let Some(pairs) = shortcuts_by_line.get(&e.line) {
                    !pairs
                        .iter()
                        .any(|(lhs, av)| e.to_var == *lhs && e.from_var == *av)
                } else {
                    true
                }
            });
        }

        for edge in pending_edges {
            dfg.add_edge(edge);
        }
    }
}

/// Extracts variable names referenced in an expression that match known variables
fn extract_vars_in_expr(
    expr: &str,
    is_php: bool,
    known_vars: &HashMap<String, usize>,
) -> Vec<String> {
    let mut vars = Vec::new();
    if is_php {
        for cap in re_php_var().captures_iter(expr) {
            let v = &cap[1];
            if (known_vars.contains_key(v) || v.starts_with('$')) && !vars.iter().any(|x| x == v) {
                vars.push(v.to_string());
            }
        }
    } else {
        for cap in re_ident().captures_iter(expr) {
            let v = &cap[1];
            if known_vars.contains_key(v) && !vars.iter().any(|x| x == v) {
                vars.push(v.to_string());
            }
        }
    }
    vars
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zig_taint_parameter_extraction() {
        let zig_code = r#"
pub fn executeCommand(cmd: []const u8, timeout: u32) !void {
    std.process.Child.run(cmd);
}
"#;
        let dfg = TaintExtractor::extract_from_source("server/worker.zig", zig_code, &[]);
        assert!(dfg.nodes.values().any(|v| v.name == "cmd" && v.version == 0));
        assert!(dfg.nodes.values().any(|v| v.name == "timeout" && v.version == 0));
        assert!(dfg.sinks.iter().any(|s| s.sink_kind == SinkKind::CommandExecution));
    }

    #[test]
    fn test_csharp_taint_parameter_extraction() {
        let cs_code = r#"
public class ReportController {
    public void RunReport(string query, int maxRows) {
        Process.Start(query);
    }
}
"#;
        let dfg = TaintExtractor::extract_from_source("server/ReportController.cs", cs_code, &[]);
        assert!(dfg.nodes.values().any(|v| v.name == "query" && v.version == 0));
        assert!(dfg.nodes.values().any(|v| v.name == "maxRows" && v.version == 0));
        assert!(dfg.sinks.iter().any(|s| s.sink_kind == SinkKind::CommandExecution));
    }
}
