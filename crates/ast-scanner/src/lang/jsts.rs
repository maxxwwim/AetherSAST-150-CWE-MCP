use core_graph::bubble::{
    AstAttribute, AstMethod, EndpointDoc, EndpointFieldSpec, SymbolBubble, SymbolKind,
};
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::OnceLock;

use super::re_call_ident;
use crate::scanner::{
    compute_complexity, detect_galaxy, detect_layer, detect_stereotype, extract_leading_doc,
    folder_from_rel_path, line_number_at, normalize_path, safe_slice, FileAnalysis, RawCall,
};

static_regex!(
    re_js_import,
    r#"import\s+(?:(\{[^};]+\})|([A-Za-z0-9_]+)|\*\s+as\s+([A-Za-z0-9_]+))?\s*(?:from\s*)?['"]([^'"\n]+)['"]"#
);
static_regex!(re_js_require, r#"require\s*\(\s*['"]([^'"\n]+)['"]\s*\)"#);
static_regex!(
    re_js_class,
    r#"(?:export\s+)?(?:class|interface)\s+([A-Za-z0-9_]+)(?:\s+extends\s+([A-Za-z0-9_]+))?"#
);
static_regex!(
    re_js_func,
    r#"(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s+([A-Za-z0-9_]+)\s*\(([^){;]*)\)"#
);
static_regex!(
    re_js_arrow,
    r#"(?:export\s+)?const\s+([A-Za-z0-9_]+)\s*=\s*(?:async\s*)?\(([^);\n]*)\)\s*=>"#
);
static_regex!(re_jsx_tag, r#"<([A-Z][A-Za-z0-9_]+)"#);
static_regex!(
    re_js_network,
    r#"(?:fetch|axios\.(?:get|post|put|delete|patch)|api(?:Client)?\.(?:get|post|put|delete))\s*\(\s*['"`]([^'"`]+)['"`]"#
);
static_regex!(re_js_submit, r#"onSubmit\s*=\s*\{\s*([A-Za-z0-9_]+)"#);
static_regex!(re_js_hook, r#"(use[A-Z][A-Za-z0-9_]*)"#);
static_regex!(re_js_ws_emit, r#"socket\.emit\(['"`]([^'"`]+)['"`]"#);
static_regex!(
    re_js_exports_fn,
    r#"(?:module\.)?exports\.([A-Za-z0-9_]+)\s*=\s*(?:async\s+)?(?:function\s*)?\(([^);\n]*)\)"#
);
static_regex!(
    re_express_route,
    r#"\b(?:router|app)\.(get|post|put|patch|delete|all)\s*\(\s*['"]([^'"]+)['"]"#
);
static_regex!(
    re_socket_on,
    r#"\bsocket\.on\s*\(\s*['"]([^'"]+)['"]\s*,\s*(?:async\s*)?\(([^)]*)\)\s*=>"#
);
static_regex!(
    re_validate_call,
    r#"validate\s*\(\s*([A-Za-z0-9_$.]+)\s*\)"#
);
static_regex!(
    re_upload_field,
    r#"\.(?:single|array|fields)\s*\(\s*['"]([^'"]+)['"]"#
);
static_regex!(
    re_res_status_json,
    r#"res\.status\s*\(\s*(\d{3})\s*\)\.(?:json|send)\s*\(\s*(\{[^;]{0,160}\})?"#
);
static_regex!(
    re_res_direct_json,
    r#"res\.(?:json|send)\s*\(\s*(\{[^;]{0,160}\})?"#
);
static_regex!(
    re_req_destructure,
    r#"const\s*\{\s*([^}]+)\}\s*=\s*req\.(body|params|query)\b"#
);
static_regex!(
    re_req_prop,
    r#"\breq\.(body|params|query)\.([A-Za-z0-9_]+)\b"#
);
static_regex!(
    re_app_use_mount,
    r#"\bapp\.use\s*\(\s*['"]([^'"]+)['"]\s*,\s*([A-Za-z0-9_]+)\s*\)"#
);
static_regex!(
    re_const_require,
    r#"(?:const|let|var)\s+([A-Za-z0-9_]+)\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)"#
);
static_regex!(
    re_zod_object_start,
    r#"([A-Za-z0-9_]+)\s*:\s*z\.object\s*\(\s*\{"#
);
static_regex!(
    re_zod_field_line,
    r#"^\s*([A-Za-z0-9_]+)\s*:\s*(z\.[A-Za-z0-9_().'",\s/:^\-\[\]\\+*?@#&!=><]+)"#
);
static_regex!(
    re_jsdoc_returns,
    r#"@returns?\s+(?:\{([^}]+)\}\s*)?([^\n*]+)"#
);

/// Extracts balanced parenthesized content starting at the `(` at `open_paren_idx`.
fn extract_balanced_parens(src: &str, open_paren_idx: usize) -> Option<(usize, &str)> {
    let bytes = src.as_bytes();
    if open_paren_idx >= bytes.len() || bytes[open_paren_idx] != b'(' {
        return None;
    }
    let mut depth: i32 = 0;
    let mut in_str: Option<u8> = None;
    let mut escaped = false;
    let mut i = open_paren_idx;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                in_str = None;
            }
        } else {
            match b {
                b'\'' | b'"' | b'`' => in_str = Some(b),
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some((i + 1, &src[open_paren_idx + 1..i]));
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

/// Splits top-level comma-separated arguments respecting (), {}, [], and strings.
fn split_top_level_args(args_str: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut paren = 0i32;
    let mut brace = 0i32;
    let mut bracket = 0i32;
    let mut in_str: Option<char> = None;
    let mut escaped = false;

    for ch in args_str.chars() {
        if let Some(q) = in_str {
            cur.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                in_str = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' | '`' => {
                in_str = Some(ch);
                cur.push(ch);
            }
            '(' => {
                paren += 1;
                cur.push(ch);
            }
            ')' => {
                paren -= 1;
                cur.push(ch);
            }
            '{' => {
                brace += 1;
                cur.push(ch);
            }
            '}' => {
                brace -= 1;
                cur.push(ch);
            }
            '[' => {
                bracket += 1;
                cur.push(ch);
            }
            ']' => {
                bracket -= 1;
                cur.push(ch);
            }
            ',' if paren == 0 && brace == 0 && bracket == 0 => {
                let t = cur.trim().to_string();
                if !t.is_empty() {
                    out.push(t);
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let t = cur.trim().to_string();
    if !t.is_empty() {
        out.push(t);
    }
    out
}

fn classify_express_access_level(route_path: &str, middlewares: &[String]) -> String {
    let lower_path = route_path.to_lowercase();
    let mut is_admin = lower_path.contains("/admin");
    let mut is_player = false;

    for mw in middlewares {
        let m = mw.to_lowercase();
        if m.contains("isadmin")
            || m.contains("requireadmin")
            || m.contains("adminonly")
            || m.contains("checkadmin")
            || m.contains("requiremoderator")
            || m.contains("ismoderator")
        {
            is_admin = true;
        } else if (m.contains("authenticatetoken")
            || m.contains("requireauth")
            || m.contains("verifytoken")
            || m.contains("isauthenticated")
            || m.contains("authmiddleware"))
            && !m.contains("optional")
        {
            is_player = true;
        }
    }

    if is_admin {
        "admin".to_string()
    } else if is_player {
        "player".to_string()
    } else {
        "public".to_string()
    }
}

fn extract_http_outputs_from_slice(slice: &str) -> Vec<String> {
    let mut outputs = Vec::new();
    let mut seen = HashSet::new();

    for cap in re_res_status_json().captures_iter(slice) {
        let code = cap.get(1).map(|m| m.as_str()).unwrap_or("200");
        let keys = cap
            .get(2)
            .map(|m| extract_object_keys_preview(m.as_str()))
            .unwrap_or_default();
        let entry = if keys.is_empty() {
            format!("HTTP {} JSON", code)
        } else {
            format!("HTTP {} JSON {{ {} }}", code, keys)
        };
        if seen.insert(entry.clone()) {
            outputs.push(entry);
        }
    }
    if outputs.is_empty() {
        for cap in re_res_direct_json().captures_iter(slice) {
            let keys = cap
                .get(1)
                .map(|m| extract_object_keys_preview(m.as_str()))
                .unwrap_or_default();
            let entry = if keys.is_empty() {
                "HTTP 200 JSON".to_string()
            } else {
                format!("HTTP 200 JSON {{ {} }}", keys)
            };
            if seen.insert(entry.clone()) {
                outputs.push(entry);
            }
        }
    }
    outputs.truncate(8);
    outputs
}

fn extract_object_keys_preview(obj_literal: &str) -> String {
    let inner = obj_literal.trim().trim_start_matches('{').trim_end_matches('}');
    let mut keys = Vec::new();
    for part in inner.split(',') {
        let p = part.trim();
        if p.is_empty() || p.starts_with("...") {
            continue;
        }
        let k = p.split(':').next().unwrap_or("").trim();
        if !k.is_empty()
            && k.len() <= 28
            && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && !keys.contains(&k.to_string())
        {
            keys.push(k.to_string());
        }
        if keys.len() >= 5 {
            break;
        }
    }
    keys.join(", ")
}

fn extract_req_inputs_from_slice(slice: &str) -> Vec<EndpointFieldSpec> {
    let mut inputs = Vec::new();
    let mut seen = HashSet::new();

    for cap in re_req_destructure().captures_iter(slice) {
        let fields = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        let source = cap.get(2).map(|m| m.as_str()).unwrap_or("body");
        for raw in fields.split(',') {
            let clean = raw
                .split('=')
                .next()
                .unwrap_or("")
                .split(':')
                .next()
                .unwrap_or("")
                .trim();
            if !clean.is_empty()
                && clean.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                && seen.insert((source.to_string(), clean.to_string()))
            {
                inputs.push(EndpointFieldSpec {
                    name: clean.to_string(),
                    field_type: Some("any".to_string()),
                    required: !raw.contains('='),
                    source: Some(source.to_string()),
                    description: None,
                });
            }
        }
    }

    for cap in re_req_prop().captures_iter(slice) {
        let source = cap.get(1).map(|m| m.as_str()).unwrap_or("body");
        let name = cap.get(2).map(|m| m.as_str()).unwrap_or("");
        if !name.is_empty() && seen.insert((source.to_string(), name.to_string())) {
            inputs.push(EndpointFieldSpec {
                name: name.to_string(),
                field_type: Some("any".to_string()),
                required: source == "params",
                source: Some(source.to_string()),
                description: None,
            });
        }
    }

    inputs
}

fn format_endpoint_args_summary(inputs: &[EndpointFieldSpec]) -> Option<String> {
    if inputs.is_empty() {
        return None;
    }
    let parts: Vec<String> = inputs
        .iter()
        .take(8)
        .map(|f| {
            let opt = if f.required { "" } else { "?" };
            let ty = f.field_type.as_deref().unwrap_or("any");
            format!("{}{}: {}", f.name, opt, ty)
        })
        .collect();
    Some(parts.join(", "))
}

fn parse_zod_schemas(content: &str) -> HashMap<String, Vec<EndpointFieldSpec>> {
    let mut schemas = HashMap::new();
    for cap in re_zod_object_start().captures_iter(content) {
        let schema_name = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        if schema_name.is_empty() {
            continue;
        }
        let open_brace = cap.get(0).unwrap().end() - 1;
        let bytes = content.as_bytes();
        let mut depth = 0i32;
        let mut end_idx = open_brace;
        let mut i = open_brace;
        while i < bytes.len() {
            match bytes[i] {
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        end_idx = i;
                        break;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        if end_idx <= open_brace {
            continue;
        }
        let block = &content[open_brace + 1..end_idx];
        let mut fields = Vec::new();
        let mut nested_depth = 0i32;
        for line in block.lines() {
            let trimmed = line.trim();
            if nested_depth == 0 {
                if let Some(fcap) = re_zod_field_line().captures(line) {
                    let fname = fcap.get(1).map(|m| m.as_str()).unwrap_or("").to_string();
                    let expr = fcap.get(2).map(|m| m.as_str()).unwrap_or("");
                    let required = !expr.contains(".optional()") && !expr.contains(".default(");
                    let ftype = if expr.contains("z.string") {
                        if expr.contains(".uuid") {
                            "string (uuid)"
                        } else if expr.contains(".email") {
                            "string (email)"
                        } else if expr.contains(".url") {
                            "string (url)"
                        } else {
                            "string"
                        }
                    } else if expr.contains("z.coerce.number") || expr.contains("z.number") {
                        if expr.contains(".int") {
                            "integer"
                        } else {
                            "number"
                        }
                    } else if expr.contains("z.boolean") {
                        "boolean"
                    } else if expr.contains("z.array") || expr.contains(".array()") {
                        "array"
                    } else if expr.contains("z.enum") {
                        "enum"
                    } else if expr.contains("z.object") {
                        "object"
                    } else {
                        "any"
                    };
                    fields.push(EndpointFieldSpec {
                        name: fname,
                        field_type: Some(ftype.to_string()),
                        required,
                        source: Some("body".to_string()),
                        description: None,
                    });
                }
            }
            for ch in trimmed.chars() {
                if ch == '{' {
                    nested_depth += 1;
                } else if ch == '}' {
                    nested_depth = (nested_depth - 1).max(0);
                }
            }
        }
        if !fields.is_empty() {
            schemas.insert(schema_name.to_string(), fields);
        }
    }
    schemas
}

/// Cross-file enrichment for JS/TS Express endpoints:
/// 1. Resolves `app.use('/api/shop', shopRoutes)` mount prefixes onto route endpoints.
/// 2. Resolves `validate(shopValidators.buyItem)` Zod schemas into structured `EndpointFieldSpec` inputs.
/// 3. Merges controller handler outputs & docstrings onto the route endpoint bubble.
pub fn enrich_js_endpoints(root_path: &Path, nodes: &mut [SymbolBubble]) {
    let has_endpoints = nodes.iter().any(|n| n.metadata.endpoint.is_some());
    if !has_endpoints {
        return;
    }

    // 1. Collect app.use mount prefixes from entry files (index.js, app.js, server.js)
    let mut route_file_prefix: HashMap<String, String> = HashMap::new();
    let mut candidate_entry_files: Vec<String> = Vec::new();
    let mut candidate_validator_files: Vec<String> = Vec::new();

    for n in nodes.iter() {
        if !n.is_file {
            continue;
        }
        let lower = n.file_path.to_lowercase();
        if lower.ends_with("/index.js")
            || lower.ends_with("/app.js")
            || lower.ends_with("/server.js")
            || lower == "index.js"
            || lower == "app.js"
            || lower == "server.js"
        {
            candidate_entry_files.push(n.file_path.clone());
        }
        if lower.contains("validator") && (lower.ends_with(".js") || lower.ends_with(".ts")) {
            candidate_validator_files.push(n.file_path.clone());
        }
    }

    for entry_rel in &candidate_entry_files {
        let full = root_path.join(entry_rel);
        let Ok(src) = std::fs::read_to_string(&full) else {
            continue;
        };
        let entry_dir = Path::new(entry_rel)
            .parent()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();

        let mut var_to_file: HashMap<String, String> = HashMap::new();
        for cap in re_const_require().captures_iter(&src) {
            let var_name = cap.get(1).map(|m| m.as_str()).unwrap_or("");
            let req_path = cap.get(2).map(|m| m.as_str()).unwrap_or("");
            if req_path.starts_with('.') {
                let joined = if entry_dir.is_empty() {
                    req_path.to_string()
                } else {
                    format!("{}/{}", entry_dir, req_path)
                };
                let mut norm = normalize_path(&joined);
                if !norm.ends_with(".js") && !norm.ends_with(".ts") {
                    norm.push_str(".js");
                }
                var_to_file.insert(var_name.to_string(), norm);
            }
        }

        for cap in re_app_use_mount().captures_iter(&src) {
            let prefix = cap.get(1).map(|m| m.as_str()).unwrap_or("").trim_end_matches('/');
            let var_name = cap.get(2).map(|m| m.as_str()).unwrap_or("");
            if let Some(target_file) = var_to_file.get(var_name) {
                route_file_prefix.insert(target_file.clone(), prefix.to_string());
            }
        }
    }

    // 2. Parse Zod validator schemas across validator files
    let mut zod_by_schema_name: HashMap<String, Vec<EndpointFieldSpec>> = HashMap::new();
    for val_rel in &candidate_validator_files {
        let full = root_path.join(val_rel);
        let Ok(src) = std::fs::read_to_string(&full) else {
            continue;
        };
        for (sname, fields) in parse_zod_schemas(&src) {
            zod_by_schema_name.insert(sname, fields);
        }
    }

    // 3. Index controller functions (outputs + req inputs + docstring) by function name
    let mut controller_info: HashMap<String, (Vec<String>, String, Option<String>)> = HashMap::new();
    for n in nodes.iter() {
        if n.is_file || n.metadata.endpoint.is_some() {
            continue;
        }
        let outputs: Vec<String> = n
            .metadata
            .methods
            .first()
            .and_then(|m| m.returns.as_deref())
            .map(|r| r.split(" | ").map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect())
            .unwrap_or_default();
        let args = n.metadata.methods.first().and_then(|m| m.args.clone());
        controller_info.insert(n.name.clone(), (outputs, n.docstring.clone(), args));
    }

    // 4. Enrich every JS/TS endpoint node
    for n in nodes.iter_mut() {
        let Some(ep) = n.metadata.endpoint.as_mut() else {
            continue;
        };

        // Prefix mount path
        if let Some(prefix) = route_file_prefix.get(&n.file_path) {
            if let Some(ref cur_path) = ep.path {
                if !cur_path.starts_with(prefix) && !cur_path.starts_with("ws://") {
                    let full_path = if cur_path == "/" {
                        prefix.clone()
                    } else {
                        format!("{}{}", prefix, cur_path)
                    };
                    ep.path = Some(full_path.clone());
                    if let Some(ref method) = ep.method {
                        n.name = format!("{} {}", method, full_path);
                    }
                }
            }
        }

        // Attach Zod schema fields if validator is referenced
        if let Some(ref val_ref) = ep.validator {
            let schema_key = val_ref.rsplit('.').next().unwrap_or(val_ref.as_str());
            if let Some(zod_fields) = zod_by_schema_name.get(schema_key) {
                let existing: HashSet<String> = ep.inputs.iter().map(|f| f.name.clone()).collect();
                for zf in zod_fields {
                    if !existing.contains(&zf.name) {
                        ep.inputs.push(zf.clone());
                    }
                }
            }
        }

        // Merge controller outputs & docstring if endpoint has a named handler
        if let Some(ref handler_ref) = ep.handler {
            let fn_name = handler_ref.rsplit('.').next().unwrap_or(handler_ref.as_str());
            if let Some((ctrl_outputs, ctrl_doc, _ctrl_args)) = controller_info.get(fn_name) {
                if ep.outputs.is_empty() && !ctrl_outputs.is_empty() {
                    ep.outputs = ctrl_outputs.clone();
                }
                if n.docstring.is_empty() && !ctrl_doc.is_empty() {
                    n.docstring = ctrl_doc.clone();
                    ep.summary = Some(ctrl_doc.clone());
                }
            }
        }

        // Default HTTP output hints if still empty
        if ep.outputs.is_empty() && ep.method.as_deref() != Some("WS") {
            let mut hints = vec!["HTTP 200 JSON".to_string()];
            if ep.validator.is_some() {
                hints.push("HTTP 400 Validation Zod".to_string());
            }
            match ep.access_level.as_deref() {
                Some("admin") => hints.push("HTTP 401/403 Admin requis".to_string()),
                Some("player") => hints.push("HTTP 401 JWT requis".to_string()),
                _ => {}
            }
            ep.outputs = hints;
        }

        // Sync formatted args & returns into AstMethod[0] for UML / Tooltip / Débrief
        let args_str = format_endpoint_args_summary(&ep.inputs);
        let returns_str = if ep.outputs.is_empty() {
            None
        } else {
            Some(ep.outputs.join(" | "))
        };
        if let Some(m) = n.metadata.methods.first_mut() {
            m.name = n.name.clone();
            m.args = args_str;
            m.returns = returns_str;
            if m.docstring.is_none() && !n.docstring.is_empty() {
                m.docstring = Some(n.docstring.clone());
            }
        }
    }
}

fn is_js_keyword(word: &str) -> bool {
    matches!(
        word,
        "if" | "for"
            | "while"
            | "switch"
            | "catch"
            | "return"
            | "require"
            | "import"
            | "function"
            | "const"
            | "let"
            | "var"
            | "throw"
            | "typeof"
            | "instanceof"
            | "new"
            | "case"
            | "default"
            | "super"
    )
}

pub(crate) fn analyze_jsts(rel_path: &str, content: &str) -> FileAnalysis {
    let mut nodes = Vec::new();
    let mut calls = Vec::new();
    let mut routes_declared = Vec::new();
    let mut routes_called = Vec::new();
    let mut ws_handlers = Vec::new();
    let mut ws_emits = Vec::new();

    let is_svelte = rel_path.ends_with(".svelte");
    let is_vue = rel_path.ends_with(".vue");
    let is_sfc = is_svelte || is_vue;
    let is_react = rel_path.ends_with(".jsx")
        || rel_path.ends_with(".tsx")
        || content.contains("React")
        || content.contains("useState");

    let galaxy = detect_galaxy(rel_path);
    let file_node_id = format!("file::{}", rel_path);
    let file_layer = if is_sfc {
        "ui".to_string()
    } else {
        detect_layer(rel_path, "")
    };
    let file_name = Path::new(rel_path)
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| rel_path.to_string());
    let folder = folder_from_rel_path(rel_path);

    let mut file_bubble = SymbolBubble::new(
        file_node_id.clone(),
        file_name.clone(),
        rel_path.to_string(),
        1,
        SymbolKind::File,
        galaxy.clone(),
        file_layer,
    );
    file_bubble.folder = folder.clone();
    file_bubble.docstring = format!("Fichier source {}", rel_path);
    file_bubble.lines_count = content.lines().count();
    file_bubble.complexity = compute_complexity(content);
    file_bubble.metadata.lines = file_bubble.lines_count;
    file_bubble.metadata.file_type = if is_svelte {
        "svelte".to_string()
    } else if is_vue {
        "vue".to_string()
    } else if is_react {
        "react".to_string()
    } else {
        "javascript".to_string()
    };
    if is_sfc {
        file_bubble.stereotype = "«Component»".to_string();
        file_bubble.symbol_type = "component".to_string();
    }
    nodes.push(file_bubble);

    if is_sfc {
        let comp_stem = Path::new(&file_name)
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();
        let mut seen_sfc_renders = HashSet::new();
        for j_cap in re_jsx_tag().captures_iter(content) {
            let rendered = j_cap.get(1).map(|m| m.as_str()).unwrap_or("");
            if !rendered.is_empty()
                && rendered != comp_stem
                && seen_sfc_renders.insert(rendered.to_string())
            {
                calls.push(RawCall {
                    caller: file_node_id.clone(),
                    callee: rendered.to_string(),
                    relation: "renders".to_string(),
                    order_label: format!("Rend <{}/>", rendered),
                });
            }
        }
        for net_cap in re_js_network().captures_iter(content) {
            if let Some(endpoint) = net_cap.get(1) {
                let ep = endpoint.as_str().trim();
                if !ep.is_empty() {
                    calls.push(RawCall {
                        caller: file_node_id.clone(),
                        callee: ep.to_string(),
                        relation: "network".to_string(),
                        order_label: format!("Réseau {}", ep),
                    });
                    routes_called.push((ep.to_string(), file_node_id.clone()));
                }
            }
        }
    }

    let cur_dir = Path::new(rel_path)
        .parent()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default();

    // 1. ES6 Imports
    for cap in re_js_import().captures_iter(content) {
        if let Some(target_match) = cap.get(4) {
            let target_path = target_match.as_str();
            if target_path.starts_with('.') {
                let joined = if cur_dir.is_empty() {
                    target_path.to_string()
                } else {
                    format!("{}/{}", cur_dir, target_path)
                };
                let norm = normalize_path(&joined);
                calls.push(RawCall {
                    caller: file_node_id.clone(),
                    callee: norm,
                    relation: "imports".to_string(),
                    order_label: "Import".to_string(),
                });
            } else {
                calls.push(RawCall {
                    caller: file_node_id.clone(),
                    callee: target_path.to_string(),
                    relation: "imports".to_string(),
                    order_label: format!("Import {}", target_path),
                });
            }

            if let Some(named_match) = cap.get(1) {
                let inner = named_match.as_str().trim_matches(|c| c == '{' || c == '}');
                for sym in inner.split(',') {
                    let clean = sym.split(" as ").next().unwrap_or("").trim();
                    if !clean.is_empty() {
                        calls.push(RawCall {
                            caller: file_node_id.clone(),
                            callee: clean.to_string(),
                            relation: "imports".to_string(),
                            order_label: format!("Import {}", clean),
                        });
                    }
                }
            }
        }
    }

    // CommonJS require('...')
    for cap in re_js_require().captures_iter(content) {
        if let Some(m) = cap.get(1) {
            let target_path = m.as_str();
            if target_path.starts_with('.') {
                let joined = if cur_dir.is_empty() {
                    target_path.to_string()
                } else {
                    format!("{}/{}", cur_dir, target_path)
                };
                calls.push(RawCall {
                    caller: file_node_id.clone(),
                    callee: normalize_path(&joined),
                    relation: "imports".to_string(),
                    order_label: "Require".to_string(),
                });
            }
        }
    }

    // 2. Classes & Interfaces
    for cap in re_js_class().captures_iter(content) {
        let name = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        if name.is_empty() {
            continue;
        }
        let extends = cap.get(2).map(|m| m.as_str().to_string());
        let match_0 = cap.get(0).unwrap();
        let line_no = line_number_at(content, match_0.start());
        let class_slice = safe_slice(content, match_0.end(), 2500);

        let node_id = format!("{}::{}", rel_path, name);
        let layer = detect_layer(rel_path, name);
        let bases = extends.clone().map(|e| vec![e]).unwrap_or_default();
        let stereo = detect_stereotype(name, true, &layer, &bases);

        calls.push(RawCall {
            caller: file_node_id.clone(),
            callee: node_id.clone(),
            relation: "contains".to_string(),
            order_label: "Contient".to_string(),
        });

        if let Some(ref ext) = extends {
            calls.push(RawCall {
                caller: node_id.clone(),
                callee: ext.clone(),
                relation: "inherits".to_string(),
                order_label: format!("Hérite de {}", ext),
            });
        }

        let mut class_bubble = SymbolBubble::new(
            node_id,
            name.to_string(),
            rel_path.to_string(),
            line_no,
            SymbolKind::ClassOrStruct,
            galaxy.clone(),
            layer,
        );
        class_bubble.folder = folder.clone();
        class_bubble.stereotype = stereo;
        class_bubble.complexity = compute_complexity(class_slice);
        class_bubble.docstring = extract_leading_doc(content, match_0.start(), false);
        nodes.push(class_bubble);
    }

    // 3. Functions & React Components
    let mut seen_fn_ids = HashSet::new();
    let masked_sfc_storage;
    let fn_scan_content = if is_sfc {
        masked_sfc_storage = security_linter::lexer::mask_literals(
            content,
            security_linter::lexer::Lang::CLike,
        );
        masked_sfc_storage.as_str()
    } else {
        content
    };

    for cap in re_js_func()
        .captures_iter(fn_scan_content)
        .chain(re_js_arrow().captures_iter(fn_scan_content))
        .chain(re_js_exports_fn().captures_iter(fn_scan_content))
    {
        let name = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        if name.is_empty() {
            continue;
        }
        let node_id = format!("{}::{}", rel_path, name);
        if !seen_fn_ids.insert(node_id.clone()) {
            continue;
        }

        let match_0 = cap.get(0).unwrap();
        let line_no = line_number_at(content, match_0.start());
        let body_slice = safe_slice(content, match_0.end(), 6000);

        let is_comp =
            name.chars().next().map(|c| c.is_uppercase()).unwrap_or(false) && is_react;
        let is_form = name.to_lowercase().contains("form")
            || body_slice.contains("<form")
            || body_slice.contains("onSubmit")
            || body_slice.contains("handleSubmit")
            || body_slice.contains("useForm");

        let layer = if is_comp {
            "ui".to_string()
        } else {
            detect_layer(rel_path, name)
        };
        let stereo = if is_form {
            "«Form»".to_string()
        } else if is_comp {
            "«Component»".to_string()
        } else {
            detect_stereotype(name, false, &layer, &[])
        };

        calls.push(RawCall {
            caller: file_node_id.clone(),
            callee: node_id.clone(),
            relation: "contains".to_string(),
            order_label: "Contient".to_string(),
        });

        for c_cap in re_call_ident().captures_iter(body_slice) {
            let callee = c_cap.get(1).map(|m| m.as_str()).unwrap_or("");
            if !callee.is_empty() && callee != name && !is_js_keyword(callee) {
                calls.push(RawCall {
                    caller: node_id.clone(),
                    callee: callee.to_string(),
                    relation: "calls".to_string(),
                    order_label: format!("Appel {}", callee),
                });
            }
        }

        for j_cap in re_jsx_tag().captures_iter(body_slice) {
            let rendered = j_cap.get(1).map(|m| m.as_str()).unwrap_or("");
            if !rendered.is_empty() && rendered != name {
                calls.push(RawCall {
                    caller: node_id.clone(),
                    callee: rendered.to_string(),
                    relation: "renders".to_string(),
                    order_label: format!("Rend <{}/>", rendered),
                });
            }
        }

        for net_cap in re_js_network().captures_iter(body_slice) {
            if let Some(endpoint) = net_cap.get(1) {
                let ep = endpoint.as_str().trim();
                if !ep.is_empty() {
                    calls.push(RawCall {
                        caller: node_id.clone(),
                        callee: ep.to_string(),
                        relation: "network".to_string(),
                        order_label: format!("Réseau {}", ep),
                    });
                    routes_called.push((ep.to_string(), node_id.clone()));
                }
            }
        }

        for sub_cap in re_js_submit().captures_iter(body_slice) {
            if let Some(handler) = sub_cap.get(1) {
                let h_name = handler.as_str();
                if h_name != name {
                    calls.push(RawCall {
                        caller: node_id.clone(),
                        callee: h_name.to_string(),
                        relation: "submits".to_string(),
                        order_label: format!("Soumet {}", h_name),
                    });
                }
            }
        }

        for ws_cap in re_js_ws_emit().captures_iter(body_slice) {
            if let Some(pkt) = ws_cap.get(1) {
                ws_emits.push((pkt.as_str().to_string(), node_id.clone()));
            }
        }

        if galaxy == "server" && (name.to_lowercase().contains("handle") || name.to_lowercase().contains("route") || rel_path.contains("api")) {
            routes_declared.push((name.to_string(), node_id.clone()));
        }

        let mut comp_attrs = Vec::new();
        for h_cap in re_js_hook().captures_iter(body_slice) {
            if let Some(h) = h_cap.get(1) {
                let h_name = h.as_str();
                if !comp_attrs.iter().any(|a: &AstAttribute| a.name == h_name) {
                    comp_attrs.push(AstAttribute {
                        name: h_name.to_string(),
                        r#type: Some("Hook".to_string()),
                    });
                }
            }
        }

        let kind = if is_form {
            SymbolKind::FormOrEndpoint
        } else {
            SymbolKind::Function
        };
        let mut fn_bubble = SymbolBubble::new(
            node_id,
            name.to_string(),
            rel_path.to_string(),
            line_no,
            kind,
            galaxy.clone(),
            layer,
        );
        fn_bubble.folder = folder.clone();
        fn_bubble.stereotype = stereo;
        fn_bubble.complexity = compute_complexity(body_slice);
        let fn_doc = extract_leading_doc(content, match_0.start(), false);
        fn_bubble.docstring = fn_doc.clone();
        fn_bubble.symbol_type = if is_form {
            "form".to_string()
        } else if is_comp {
            "component".to_string()
        } else {
            "function".to_string()
        };
        let raw_params = cap
            .get(2)
            .map(|m| m.as_str().trim())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        let detected_outputs = extract_http_outputs_from_slice(body_slice);
        let jsdoc_ret = re_jsdoc_returns().captures(&fn_doc).map(|c| {
            let ty = c.get(1).map(|m| m.as_str().trim()).unwrap_or("");
            let desc = c.get(2).map(|m| m.as_str().trim()).unwrap_or("");
            if !ty.is_empty() && !desc.is_empty() {
                format!("{} — {}", ty, desc)
            } else if !ty.is_empty() {
                ty.to_string()
            } else {
                desc.to_string()
            }
        });
        let returns_val = if !detected_outputs.is_empty() {
            Some(detected_outputs.join(" | "))
        } else {
            jsdoc_ret
        };

        fn_bubble.metadata.attributes = comp_attrs;
        fn_bubble.metadata.methods.push(AstMethod {
            name: name.to_string(),
            args: raw_params,
            returns: returns_val,
            is_async: Some(match_0.as_str().contains("async")),
            calls: Vec::new(),
            docstring: if fn_doc.is_empty() { None } else { Some(fn_doc) },
        });
        nodes.push(fn_bubble);
    }

    // 4. Express HTTP Endpoints (router.get/post/put/patch/delete/all & app.<verb>)
    if !is_sfc {
        let mut seen_ep_ids = HashSet::new();
        for cap in re_express_route().captures_iter(content) {
            let match_0 = cap.get(0).unwrap();
            let verb = cap.get(1).map(|m| m.as_str()).unwrap_or("get").to_uppercase();
            let route_path = cap.get(2).map(|m| m.as_str()).unwrap_or("/").to_string();
            let line_no = line_number_at(content, match_0.start());

            let Some(rel_open) = match_0.as_str().find('(') else {
                continue;
            };
            let open_paren_idx = match_0.start() + rel_open;
            let Some((_end_idx, full_args_str)) = extract_balanced_parens(content, open_paren_idx) else {
                continue;
            };

            let arg_list = split_top_level_args(full_args_str);
            if arg_list.len() < 2 {
                continue;
            }

            let handler_raw = arg_list.last().cloned().unwrap_or_default();
            let middle_args = &arg_list[1..arg_list.len() - 1];

            let mut middlewares = Vec::new();
            let mut validator_ref: Option<String> = None;
            let mut inputs: Vec<EndpointFieldSpec> = Vec::new();

            // Extract :param path parameters
            for seg in route_path.split('/') {
                if let Some(pname) = seg.strip_prefix(':') {
                    let clean_p = pname.trim_matches(|c: char| !c.is_alphanumeric() && c != '_');
                    if !clean_p.is_empty() {
                        inputs.push(EndpointFieldSpec {
                            name: clean_p.to_string(),
                            field_type: Some("string (path)".to_string()),
                            required: true,
                            source: Some("params".to_string()),
                            description: None,
                        });
                    }
                }
            }

            for mw in middle_args {
                let compact: String = mw.split_whitespace().collect::<Vec<_>>().join(" ");
                if let Some(vcap) = re_validate_call().captures(&compact) {
                    if let Some(vref) = vcap.get(1) {
                        validator_ref = Some(vref.as_str().to_string());
                    }
                }
                if let Some(ucap) = re_upload_field().captures(&compact) {
                    if let Some(ufield) = ucap.get(1) {
                        inputs.push(EndpointFieldSpec {
                            name: ufield.as_str().to_string(),
                            field_type: Some("File (multipart)".to_string()),
                            required: true,
                            source: Some("file".to_string()),
                            description: None,
                        });
                    }
                }
                middlewares.push(compact);
            }

            let access_level = classify_express_access_level(&route_path, &middlewares);
            let is_inline_handler = handler_raw.contains("=>") || handler_raw.starts_with("function");
            let handler_name = if is_inline_handler {
                None
            } else {
                Some(handler_raw.trim().to_string())
            };

            let mut outputs = Vec::new();
            if is_inline_handler {
                outputs = extract_http_outputs_from_slice(&handler_raw);
                for inp in extract_req_inputs_from_slice(&handler_raw) {
                    if !inputs.iter().any(|x| x.name == inp.name && x.source == inp.source) {
                        inputs.push(inp);
                    }
                }
            }

            let mut ep_id = format!("{}::{} {}", rel_path, verb, route_path);
            if !seen_ep_ids.insert(ep_id.clone()) {
                ep_id = format!("{}::{} {}@L{}", rel_path, verb, route_path, line_no);
                seen_ep_ids.insert(ep_id.clone());
            }

            let ep_doc = extract_leading_doc(content, match_0.start(), false);
            let mut tags = vec![
                "endpoint".to_string(),
                "http".to_string(),
                verb.to_lowercase(),
                access_level.clone(),
            ];
            if middlewares.iter().any(|m| m.contains("verifyCsrfOrigin")) {
                tags.push("csrf-protected".to_string());
            }
            if validator_ref.is_some() {
                tags.push("zod-validated".to_string());
            }

            let ep_name = format!("{} {}", verb, route_path);
            let mut ep_bubble = SymbolBubble::new(
                ep_id.clone(),
                ep_name.clone(),
                rel_path.to_string(),
                line_no,
                SymbolKind::FormOrEndpoint,
                "server".to_string(),
                "action".to_string(),
            );
            ep_bubble.folder = folder.clone();
            ep_bubble.stereotype = "«Endpoint»".to_string();
            ep_bubble.symbol_type = "endpoint".to_string();
            ep_bubble.docstring = ep_doc.clone();
            ep_bubble.complexity = 1 + middlewares.len() as u32;
            ep_bubble.metadata.access_level = Some(access_level.clone());
            ep_bubble.metadata.tags = tags;

            let args_summary = format_endpoint_args_summary(&inputs);
            let returns_summary = if outputs.is_empty() {
                None
            } else {
                Some(outputs.join(" | "))
            };
            ep_bubble.metadata.endpoint = Some(EndpointDoc {
                method: Some(verb),
                path: Some(route_path.clone()),
                access_level: Some(access_level),
                middlewares,
                handler: handler_name.clone(),
                validator: validator_ref,
                inputs,
                outputs,
                summary: if ep_doc.is_empty() { None } else { Some(ep_doc.clone()) },
            });
            ep_bubble.metadata.methods.push(AstMethod {
                name: ep_name,
                args: args_summary,
                returns: returns_summary,
                is_async: Some(true),
                calls: handler_name
                    .as_ref()
                    .map(|h| vec![h.rsplit('.').next().unwrap_or(h).to_string()])
                    .unwrap_or_default(),
                docstring: if ep_doc.is_empty() { None } else { Some(ep_doc) },
            });

            calls.push(RawCall {
                caller: file_node_id.clone(),
                callee: ep_id.clone(),
                relation: "contains".to_string(),
                order_label: "Contient".to_string(),
            });
            if let Some(ref h) = handler_name {
                let target_fn = h.rsplit('.').next().unwrap_or(h).to_string();
                if !target_fn.is_empty() {
                    calls.push(RawCall {
                        caller: ep_id.clone(),
                        callee: target_fn,
                        relation: "calls".to_string(),
                        order_label: format!("Handler {}", h),
                    });
                }
            }
            routes_declared.push((route_path, ep_id));
            nodes.push(ep_bubble);
        }

        // 5. Socket.IO WebSocket Endpoints (socket.on('event', ...))
        let mut seen_ws_ids = HashSet::new();
        for cap in re_socket_on().captures_iter(content) {
            let match_0 = cap.get(0).unwrap();
            let event_name = cap.get(1).map(|m| m.as_str()).unwrap_or("").trim();
            if event_name.is_empty()
                || matches!(event_name, "disconnect" | "disconnecting" | "error" | "connect_error")
            {
                continue;
            }
            let raw_cb_args = cap.get(2).map(|m| m.as_str()).unwrap_or("").trim();
            let line_no = line_number_at(content, match_0.start());
            let body_slice = safe_slice(content, match_0.end(), 1500);

            let lower_body = body_slice.to_lowercase();
            let access_level = if lower_body.contains("isadmin")
                || lower_body.contains("role !== 'admin'")
                || lower_body.contains("role === 'admin'")
                || event_name.to_lowercase().contains("admin")
            {
                "admin".to_string()
            } else if lower_body.contains("socket.user")
                || lower_body.contains("socket.userid")
                || lower_body.contains("userid")
                || content.contains("io.use(")
            {
                "player".to_string()
            } else {
                "public".to_string()
            };

            let mut inputs = Vec::new();
            let cleaned_args = raw_cb_args.trim_matches(|c| c == '{' || c == '}' || c == ' ');
            for part in cleaned_args.split(',') {
                let p = part.split('=').next().unwrap_or("").trim();
                if !p.is_empty() && p != "callback" && p != "ack" {
                    inputs.push(EndpointFieldSpec {
                        name: p.to_string(),
                        field_type: Some("payload".to_string()),
                        required: !part.contains('='),
                        source: Some("socket".to_string()),
                        description: None,
                    });
                }
            }

            let mut outputs = Vec::new();
            let mut seen_emits = HashSet::new();
            for ecap in re_js_ws_emit().captures_iter(body_slice) {
                if let Some(em) = ecap.get(1) {
                    let ev = em.as_str().to_string();
                    if seen_emits.insert(ev.clone()) {
                        outputs.push(format!("WS emit '{}'", ev));
                    }
                }
            }

            let mut ws_id = format!("{}::WS {}", rel_path, event_name);
            if !seen_ws_ids.insert(ws_id.clone()) {
                ws_id = format!("{}::WS {}@L{}", rel_path, event_name, line_no);
                seen_ws_ids.insert(ws_id.clone());
            }

            let ws_doc = extract_leading_doc(content, match_0.start(), false);
            let ws_name = format!("WS {}", event_name);
            let mut ws_bubble = SymbolBubble::new(
                ws_id.clone(),
                ws_name.clone(),
                rel_path.to_string(),
                line_no,
                SymbolKind::FormOrEndpoint,
                "server".to_string(),
                "action".to_string(),
            );
            ws_bubble.folder = folder.clone();
            ws_bubble.stereotype = "«WS Endpoint»".to_string();
            ws_bubble.symbol_type = "ws_endpoint".to_string();
            ws_bubble.docstring = ws_doc.clone();
            ws_bubble.complexity = compute_complexity(body_slice);
            ws_bubble.metadata.access_level = Some(access_level.clone());
            ws_bubble.metadata.tags = vec![
                "endpoint".to_string(),
                "websocket".to_string(),
                access_level.clone(),
            ];
            let args_summary = format_endpoint_args_summary(&inputs);
            let returns_summary = if outputs.is_empty() {
                None
            } else {
                Some(outputs.join(" | "))
            };
            ws_bubble.metadata.endpoint = Some(EndpointDoc {
                method: Some("WS".to_string()),
                path: Some(format!("ws://{}", event_name)),
                access_level: Some(access_level),
                middlewares: vec!["socket.io".to_string()],
                handler: None,
                validator: None,
                inputs,
                outputs,
                summary: if ws_doc.is_empty() { None } else { Some(ws_doc.clone()) },
            });
            ws_bubble.metadata.methods.push(AstMethod {
                name: ws_name,
                args: args_summary,
                returns: returns_summary,
                is_async: Some(match_0.as_str().contains("async")),
                calls: Vec::new(),
                docstring: if ws_doc.is_empty() { None } else { Some(ws_doc) },
            });

            calls.push(RawCall {
                caller: file_node_id.clone(),
                callee: ws_id.clone(),
                relation: "contains".to_string(),
                order_label: "Contient".to_string(),
            });
            ws_handlers.push((event_name.to_string(), ws_id));
            nodes.push(ws_bubble);
        }
    }

    FileAnalysis {
        rel_path: rel_path.to_string(),
        folder,
        raw_content: content.to_string(),
        nodes,
        calls,
        routes_declared,
        routes_called,
        ws_handlers,
        ws_emits,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_express_routes_roles_and_zod_enrichment() {
        let root_buf = std::env::temp_dir().join(format!(
            "aether_jsts_endpoint_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root_buf);
        let root = root_buf.as_path();
        std::fs::create_dir_all(root.join("backend/routes")).unwrap();
        std::fs::create_dir_all(root.join("backend/validators")).unwrap();
        std::fs::create_dir_all(root.join("backend/controllers")).unwrap();

        let index_js = r#"
const shopRoutes = require('./routes/shopRoutes');
app.use('/api/shop', shopRoutes);
"#;
        let validator_js = r#"
const { z } = require('zod');
const shopValidators = {
    buyItem: z.object({
        templateId: z.string().uuid("invalid"),
        quantity: z.number().int().optional()
    })
};
module.exports = shopValidators;
"#;
        let controller_js = r#"
// Effectue l'achat atomique d'un meuble
exports.buyItem = async (req, res) => {
    return res.status(200).json({ success: true, itemId: 1 });
};
"#;
        let routes_js = r#"
// Catalogue public
router.get('/catalog', optionalAuthenticateToken, shopController.getCatalog);
// Achat joueur
router.post('/buy', authenticateToken, verifyCsrfOrigin, validate(shopValidators.buyItem), shopController.buyItem);
// Suppression admin
router.delete('/templates/:id', authenticateToken, isAdmin, shopController.deleteTemplate);
socket.on('room:join', ({ roomId }) => {
    if (!socket.userId) return;
    socket.emit('room:state', { ok: true });
});
"#;
        std::fs::write(root.join("backend/index.js"), index_js).unwrap();
        std::fs::write(root.join("backend/validators/shopValidator.js"), validator_js).unwrap();
        std::fs::write(root.join("backend/controllers/shopController.js"), controller_js).unwrap();
        std::fs::write(root.join("backend/routes/shopRoutes.js"), routes_js).unwrap();

        let mut all_nodes = Vec::new();
        all_nodes.extend(analyze_jsts("backend/index.js", index_js).nodes);
        all_nodes.extend(analyze_jsts("backend/validators/shopValidator.js", validator_js).nodes);
        all_nodes.extend(analyze_jsts("backend/controllers/shopController.js", controller_js).nodes);
        all_nodes.extend(analyze_jsts("backend/routes/shopRoutes.js", routes_js).nodes);

        enrich_js_endpoints(root, &mut all_nodes);

        let catalog = all_nodes.iter().find(|n| n.name == "GET /api/shop/catalog").expect("catalog endpoint");
        assert_eq!(catalog.metadata.access_level.as_deref(), Some("public"));

        let buy = all_nodes.iter().find(|n| n.name == "POST /api/shop/buy").expect("buy endpoint");
        assert_eq!(buy.metadata.access_level.as_deref(), Some("player"));
        let buy_ep = buy.metadata.endpoint.as_ref().expect("endpoint doc");
        assert!(buy_ep.inputs.iter().any(|f| f.name == "templateId" && f.required && f.field_type.as_deref() == Some("string (uuid)")));
        assert!(buy_ep.inputs.iter().any(|f| f.name == "quantity" && !f.required));
        assert!(buy_ep.outputs.iter().any(|o| o.contains("HTTP 200 JSON")));

        let del = all_nodes.iter().find(|n| n.name == "DELETE /api/shop/templates/:id").expect("delete endpoint");
        assert_eq!(del.metadata.access_level.as_deref(), Some("admin"));
        let del_ep = del.metadata.endpoint.as_ref().expect("del endpoint doc");
        assert!(del_ep.inputs.iter().any(|f| f.name == "id" && f.source.as_deref() == Some("params")));

        let ws = all_nodes.iter().find(|n| n.name == "WS room:join").expect("ws endpoint");
        assert_eq!(ws.metadata.access_level.as_deref(), Some("player"));
        assert_eq!(ws.symbol_type, "ws_endpoint");
        let _ = std::fs::remove_dir_all(&root_buf);
    }
}
