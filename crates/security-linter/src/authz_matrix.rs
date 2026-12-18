use crate::linter::{CveRuleDef, LinterViolation};
use core_graph::authz::{AuthzGroupBaseline, AuthzMatrixReport, RouteAuthEntry};
use regex::Regex;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::OnceLock;

macro_rules! static_re {
    ($name:ident, $pat:expr) => {
        fn $name() -> &'static Regex {
            static RE: OnceLock<Regex> = OnceLock::new();
            RE.get_or_init(|| Regex::new($pat).expect("valid static regex in authz_matrix"))
        }
    };
}

// Rust Axum: .route("/api/admin/users", get(list_users).post(create_user))
static_re!(
    re_axum_route,
    r#"\.route\(\s*"([^"]+)"\s*,\s*([^)]+\([^)]*\)(?:\s*\.\s*(?:get|post|put|delete|patch)\([^)]*\))*)"#
);
static_re!(
    re_axum_method_handler,
    r#"\b(get|post|put|delete|patch)\s*\(\s*([A-Za-z0-9_:]+)"#
);
// Rust Actix / Rocket attribute: #[get("/api/users")]
static_re!(
    re_rust_attr_route,
    r#"#\[\s*(?:actix_web::)?(get|post|put|delete|patch)\(\s*"([^"]+)"\s*\)\s*\]"#
);
// Rust Axum router layer: .layer(middleware::from_fn(auth_mw)) or .route_layer(...)
static_re!(
    re_rust_layer,
    r#"\.(?:route_layer|layer)\s*\(([^;\n]+)"#
);

// JS/TS Express / Fastify / Hono: router.post('/api/admin/delete', requireAdmin, deleteHandler)
static_re!(
    re_js_route,
    r#"\b(?:app|router|server|api|v1|adminRouter|userRouter)\.(get|post|put|delete|patch)\s*\(\s*["'`]([^"'`]+)["'`]\s*,([^\n;)]+)"#
);
// JS/TS router.use(...) middleware
static_re!(
    re_js_router_use,
    r#"\b(?:app|router|server|api|adminRouter)\s*\.use\s*\(([^;\n]+)"#
);

// Python FastAPI / Flask: @app.post("/api/admin/export") or @router.get("/items")
static_re!(
    re_py_route,
    r#"@\s*(?:app|router|bp|blueprint|api)\.(get|post|put|delete|patch|route)\s*\(\s*["']([^"']+)["']([^)]*)\)"#
);
static_re!(re_py_def, r#"^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)"#);
static_re!(re_py_depends, r#"(?:Depends|Security)\(\s*([A-Za-z_][A-Za-z0-9_.]*)\s*\)"#);
static_re!(re_py_decorator_guard, r#"@\s*([A-Za-z_][A-Za-z0-9_.]*(?:auth|login|admin|perm|role|jwt|guard|token|protect|require)[A-Za-z0-9_.]*)"#);

// PHP Laravel: Route::post('/admin/users', [AdminController::class, 'store'])->middleware('auth')
static_re!(
    re_php_laravel_route,
    r#"Route::(get|post|put|delete|patch)\s*\(\s*['"]([^'"]+)['"]\s*,\s*([^;\n]+)"#
);
static_re!(re_php_middleware, r#"middleware\s*\(\s*\[?\s*['"]([^'"]+)['"]"#);
// PHP Symfony attribute: #[Route('/admin/export', methods: ['POST'])]
static_re!(re_php_symfony_route, r#"#\[\s*Route\(\s*['"]([^'"]+)['"]([^\]]*)\)\s*\]"#);
static_re!(re_php_is_granted, r#"#\[\s*IsGranted\(\s*['"]([^'"]+)['"]"#);

// C# ASP.NET: [HttpPost("admin/export")] or [Route("api/[controller]")]
static_re!(
    re_cs_http_attr,
    r#"\[\s*Http(Get|Post|Put|Delete|Patch)(?:\(\s*"([^"]*)"\s*\))?\s*\]"#
);
static_re!(re_cs_class_route, r#"\[\s*Route\(\s*"([^"]+)"\s*\)\s*\]"#);

// Generic function body extraction for cross-file handler inspection
static_re!(
    re_fn_header,
    r#"(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\(|(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(|(?:export\s+)?const\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>|(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\("#
);

/// Analyseur cross-fichiers de Matrice d'Autorisation (Route × AuthZ Guard) et chasseur
/// de routes orphelines / IDOR / Broken Access Control (CWE-862 & CWE-306).
pub struct AuthzMatrixAnalyzer;

impl AuthzMatrixAnalyzer {
    /// Définitions des 2 règles `AETHER-AUTHZ-*` exposées dans le catalogue SAST.
    pub fn definitions() -> Vec<CveRuleDef> {
        vec![
            CveRuleDef {
                rule_id: "AETHER-AUTHZ-ORPHAN-ROUTE".to_string(),
                cve_id: "CWE-862 / AUTHZ-MISSING-GUARD-OUTLIER".to_string(),
                name: "AuthZ Matrix: Route Orpheline Sans Garde d'Authentification (Outlier de Groupe)".to_string(),
                category: "Access Control / Bug Bounty Hunting".to_string(),
                severity: "CRITICAL".to_string(),
                description: "Endpoint HTTP/API appartenant à un groupe protégé (ex: /api/admin/*) où les routes paires imposent un middleware/guard d'authentification, mais cette route ne possède aucun garde détecté (Broken Access Control / IDOR).".to_string(),
                default_enabled: true,
            },
            CveRuleDef {
                rule_id: "AETHER-AUTHZ-SENSITIVE-MUTATION-UNPROTECTED".to_string(),
                cve_id: "CWE-306 / AUTHZ-UNPROTECTED-SENSITIVE-ENDPOINT".to_string(),
                name: "AuthZ Matrix: Mutation ou Route Privilégiée Non Protégée".to_string(),
                category: "Access Control / Bug Bounty Hunting".to_string(),
                severity: "HIGH".to_string(),
                description: "Endpoint sensible (admin, billing, export, users, roles, tokens, config) ou mutation POST/PUT/DELETE/PATCH dépourvu de tout middleware ou vérification d'autorisation dans un projet disposant de gardes d'auth.".to_string(),
                default_enabled: true,
            },
        ]
    }

    /// Exécute l'analyse complète Route × AuthZ sur tous les fichiers sources du projet.
    pub fn analyze_project(files: &[(&str, &str)]) -> (AuthzMatrixReport, Vec<LinterViolation>) {
        // 1. Index cross-file handler bodies -> detected auth guards inside each handler
        let mut handler_guards: HashMap<String, Vec<String>> = HashMap::new();
        for &(file_path, content) in files {
            if Self::should_skip_file(file_path) {
                continue;
            }
            Self::index_handler_guards(content, &mut handler_guards);
        }

        // 2. Extract routes across all supported frameworks
        let mut routes: Vec<RouteAuthEntry> = Vec::new();
        for &(file_path, content) in files {
            if Self::should_skip_file(file_path) {
                continue;
            }
            let lower = file_path.replace('\\', "/").to_ascii_lowercase();
            if lower.ends_with(".rs") {
                Self::extract_rust_routes(file_path, content, &handler_guards, &mut routes);
            } else if lower.ends_with(".ts")
                || lower.ends_with(".tsx")
                || lower.ends_with(".js")
                || lower.ends_with(".jsx")
                || lower.ends_with(".mjs")
                || lower.ends_with(".cjs")
            {
                Self::extract_js_routes(file_path, content, &handler_guards, &mut routes);
            } else if lower.ends_with(".py") {
                Self::extract_python_routes(file_path, content, &handler_guards, &mut routes);
            } else if lower.ends_with(".php") {
                Self::extract_php_routes(file_path, content, &handler_guards, &mut routes);
            } else if lower.ends_with(".cs") {
                Self::extract_csharp_routes(file_path, content, &mut routes);
            }
        }

        // 3. Build group baselines & detect statistical outliers + unprotected sensitive mutations
        let project_has_any_auth = routes.iter().any(|r| !r.auth_guards.is_empty());
        let mut group_indices: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (idx, r) in routes.iter().enumerate() {
            group_indices.entry(r.group_prefix.clone()).or_default().push(idx);
        }

        let mut groups: Vec<AuthzGroupBaseline> = Vec::new();
        let mut violations: Vec<LinterViolation> = Vec::new();

        for (prefix, indices) in &group_indices {
            let mut protected = 0usize;
            let mut unprotected = 0usize;
            let mut public_exempt = 0usize;
            let mut guard_freq: HashMap<String, usize> = HashMap::new();

            for &idx in indices {
                let r = &routes[idx];
                if r.is_public_exempt {
                    public_exempt += 1;
                } else if !r.auth_guards.is_empty() {
                    protected += 1;
                    for g in &r.auth_guards {
                        *guard_freq.entry(g.clone()).or_insert(0) += 1;
                    }
                } else {
                    unprotected += 1;
                }
            }

            let non_public = protected + unprotected;
            let coverage = if non_public > 0 {
                protected as f32 / non_public as f32
            } else {
                1.0
            };

            let mut sorted_guards: Vec<(String, usize)> = guard_freq.into_iter().collect();
            sorted_guards.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            let dominant_guards: Vec<String> = sorted_guards
                .into_iter()
                .take(3)
                .map(|(g, _)| g)
                .collect();

            // Flag orphan outliers inside protected groups (>= 2 protected peers AND >= 50% coverage)
            let is_protected_group = protected >= 2 && coverage >= 0.5;
            for &idx in indices {
                let r = &mut routes[idx];
                if r.is_public_exempt || !r.auth_guards.is_empty() {
                    continue;
                }

                if is_protected_group {
                    let expected = dominant_guards.join(", ");
                    let reason = format!(
                        "Orphan route in protected group '{}' ({}/{} peers guarded by [{}])",
                        prefix, protected, non_public, expected
                    );
                    r.is_outlier = true;
                    r.risk_reason = Some(reason.clone());
                    violations.push(LinterViolation {
                        file_path: r.file_path.clone(),
                        line_number: r.line_number,
                        rule_id: "AETHER-AUTHZ-ORPHAN-ROUTE".to_string(),
                        cve_id: "CWE-862 / AUTHZ-MISSING-GUARD-OUTLIER".to_string(),
                        severity: "CRITICAL".to_string(),
                        message: format!(
                            "🕵️ [AUTHZ-MATRIX] Orphan unprotected route `{} {}` (handler `{}`): {}.",
                            r.method, r.path, r.handler, reason
                        ),
                        transmitted_data: Some(format!("{} {}", r.method, r.path)),
                        transmitted_type: Some("CWE-862 Missing AuthZ Guard Outlier".to_string()),
                        remediation: format!(
                            "Apply the group's authorization guard(s) ([{}]) to `{} {}` or explicitly document it as intentionally public.",
                            expected, r.method, r.path
                        ),
                    });
                } else if r.is_sensitive_prefix && (r.is_mutating || project_has_any_auth) {
                    let reason = format!(
                        "Sensitive {} endpoint `{}` has no detected authentication/authorization guard",
                        r.method, r.path
                    );
                    r.is_outlier = true;
                    r.risk_reason = Some(reason.clone());
                    violations.push(LinterViolation {
                        file_path: r.file_path.clone(),
                        line_number: r.line_number,
                        rule_id: "AETHER-AUTHZ-SENSITIVE-MUTATION-UNPROTECTED".to_string(),
                        cve_id: "CWE-306 / AUTHZ-UNPROTECTED-SENSITIVE-ENDPOINT".to_string(),
                        severity: "HIGH".to_string(),
                        message: format!(
                            "🕵️ [AUTHZ-MATRIX] Unprotected sensitive endpoint `{} {}` (handler `{}`): {}.",
                            r.method, r.path, r.handler, reason
                        ),
                        transmitted_data: Some(format!("{} {}", r.method, r.path)),
                        transmitted_type: Some("CWE-306 Unprotected Sensitive Route".to_string()),
                        remediation: "Enforce server-side authentication and role/ownership authorization middleware before executing sensitive or mutating handlers.".to_string(),
                    });
                }
            }

            groups.push(AuthzGroupBaseline {
                group_prefix: prefix.clone(),
                total_routes: indices.len(),
                protected_routes: protected,
                unprotected_routes: unprotected,
                public_exempt_routes: public_exempt,
                dominant_guards,
                coverage_ratio: (coverage * 1000.0).round() / 1000.0,
            });
        }

        let total_routes = routes.len();
        let protected_routes = routes
            .iter()
            .filter(|r| !r.is_public_exempt && !r.auth_guards.is_empty())
            .count();
        let public_exempt_routes = routes.iter().filter(|r| r.is_public_exempt).count();
        let unprotected_routes = routes
            .iter()
            .filter(|r| !r.is_public_exempt && r.auth_guards.is_empty())
            .count();
        let orphan_outliers = routes.iter().filter(|r| r.is_outlier).count();

        let report = AuthzMatrixReport {
            total_routes,
            protected_routes,
            unprotected_routes,
            public_exempt_routes,
            orphan_outliers,
            groups,
            routes,
        };

        (report, violations)
    }

    fn should_skip_file(file_path: &str) -> bool {
        let lower = file_path.replace('\\', "/").to_ascii_lowercase();
        lower.contains("/tests/")
            || lower.starts_with("tests/")
            || lower.contains("/fixtures/")
            || lower.contains(".test.")
            || lower.contains(".spec.")
            || lower.ends_with("_test.rs")
            || lower.ends_with("_tests.rs")
            || lower.ends_with("authz_matrix.rs")
            || lower.ends_with("ai_agent_rules.rs")
    }

    /// Scans function definitions in a file and maps `fn_name -> detected auth guards in its body`.
    fn index_handler_guards(content: &str, out: &mut HashMap<String, Vec<String>>) {
        let lines: Vec<&str> = content.lines().collect();
        for (idx, &line) in lines.iter().enumerate() {
            if let Some(caps) = re_fn_header().captures(line) {
                let fn_name = caps
                    .get(1)
                    .or_else(|| caps.get(2))
                    .or_else(|| caps.get(3))
                    .or_else(|| caps.get(4))
                    .map(|m| m.as_str().to_string());
                if let Some(name) = fn_name {
                    let end = (idx + 35).min(lines.len());
                    let slice = lines[idx..end].join("\n");
                    let guards = Self::detect_guards_in_snippet(&slice);
                    if !guards.is_empty() {
                        let entry = out.entry(name).or_default();
                        for g in guards {
                            if !entry.contains(&g) {
                                entry.push(g);
                            }
                        }
                    }
                }
            }
        }
    }

    fn extract_rust_routes(
        file_path: &str,
        content: &str,
        handler_guards: &HashMap<String, Vec<String>>,
        out: &mut Vec<RouteAuthEntry>,
    ) {
        let lines: Vec<&str> = content.lines().collect();
        // Detect router-wide auth/local-guard layers in this file (e.g., `.layer(middleware::from_fn(local_guard_middleware))`)
        let mut file_layer_guards: Vec<String> = Vec::new();
        for caps in re_rust_layer().captures_iter(content) {
            let layer_expr = &caps[1];
            for g in Self::detect_guards_in_snippet(layer_expr) {
                if !file_layer_guards.contains(&g) {
                    file_layer_guards.push(g);
                }
            }
        }

        for (idx, &line) in lines.iter().enumerate() {
            let line_no = idx + 1;
            let trimmed = line.trim();
            if trimmed == "#[cfg(test)]" || trimmed == "mod tests {" {
                break;
            }
            if trimmed.starts_with("//") {
                continue;
            }

            // Axum `.route("/api/...", get(h1).post(h2))`
            if let Some(caps) = re_axum_route().captures(trimmed) {
                let path = caps[1].to_string();
                let methods_expr = &caps[2];
                for m_cap in re_axum_method_handler().captures_iter(methods_expr) {
                    let method = m_cap[1].to_ascii_uppercase();
                    let handler = m_cap[2].rsplit("::").next().unwrap_or(&m_cap[2]).to_string();
                    let mut guards = file_layer_guards.clone();
                    // Check immediate chained `.route_layer(...)` / `.layer(...)` on same or next 2 lines
                    let next_window = lines[idx..(idx + 3).min(lines.len())].join(" ");
                    if next_window.contains("route_layer(") {
                        for g in Self::detect_guards_in_snippet(&next_window) {
                            if !guards.contains(&g) {
                                guards.push(g);
                            }
                        }
                    }
                    if let Some(hg) = handler_guards.get(&handler) {
                        for g in hg {
                            if !guards.contains(g) {
                                guards.push(g.clone());
                            }
                        }
                    }
                    out.push(Self::build_entry(
                        method,
                        path.clone(),
                        handler,
                        file_path,
                        line_no,
                        "axum",
                        guards,
                        false,
                    ));
                }
                continue;
            }

            // Actix / Rocket attribute `#[post("/api/admin/ban")]`
            if let Some(caps) = re_rust_attr_route().captures(trimmed) {
                let method = caps[1].to_ascii_uppercase();
                let path = caps[2].to_string();
                let next_window = lines[idx..(idx + 25).min(lines.len())].join("\n");
                let handler = Self::find_next_fn_name(&lines[idx..(idx + 6).min(lines.len())])
                    .unwrap_or_else(|| "handler".to_string());
                let mut guards = Self::detect_guards_in_snippet(&next_window);
                if let Some(hg) = handler_guards.get(&handler) {
                    for g in hg {
                        if !guards.contains(g) {
                            guards.push(g.clone());
                        }
                    }
                }
                out.push(Self::build_entry(
                    method,
                    path,
                    handler,
                    file_path,
                    line_no,
                    "actix/rocket",
                    guards,
                    next_window.to_ascii_lowercase().contains("allow_anonymous"),
                ));
            }
        }
    }

    fn extract_js_routes(
        file_path: &str,
        content: &str,
        handler_guards: &HashMap<String, Vec<String>>,
        out: &mut Vec<RouteAuthEntry>,
    ) {
        let lines: Vec<&str> = content.lines().collect();
        // Track router-level `.use(authMiddleware)` mounted before routes
        let mut active_router_guards: Vec<String> = Vec::new();
        let mut scoped_guards: Vec<(String, Vec<String>)> = Vec::new();

        for (idx, &line) in lines.iter().enumerate() {
            let line_no = idx + 1;
            let trimmed = line.trim();
            if trimmed.starts_with("//") || trimmed.starts_with('*') {
                continue;
            }

            if let Some(caps) = re_js_router_use().captures(trimmed) {
                let expr = &caps[1];
                let detected = Self::detect_guards_in_snippet(expr);
                if !detected.is_empty() {
                    if let Some(prefix) = Self::extract_first_quoted_path(expr) {
                        scoped_guards.push((prefix, detected));
                    } else {
                        for g in detected {
                            if !active_router_guards.contains(&g) {
                                active_router_guards.push(g);
                            }
                        }
                    }
                }
            }

            if let Some(caps) = re_js_route().captures(trimmed) {
                let method = caps[1].to_ascii_uppercase();
                let path = caps[2].to_string();
                let args_tail = &caps[3];

                let mut guards = active_router_guards.clone();
                for (prefix, sg) in &scoped_guards {
                    if path.starts_with(prefix) {
                        for g in sg {
                            if !guards.contains(g) {
                                guards.push(g.clone());
                            }
                        }
                    }
                }

                // Inline middleware arguments before final handler: `(requireAuth, requireAdmin, async (req, res) => ...)`
                let parts: Vec<&str> = args_tail.split(',').map(str::trim).collect();
                let handler_part = parts.last().copied().unwrap_or("anonymous");
                let handler = handler_part
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '.')
                    .find(|s| !s.is_empty() && *s != "async")
                    .unwrap_or("anonymous")
                    .to_string();

                for p in &parts {
                    for g in Self::detect_guards_in_snippet(p) {
                        if !guards.contains(&g) {
                            guards.push(g);
                        }
                    }
                }

                // Inspect inline body (next 15 lines) + cross-file handler body
                let inline_body = lines[idx..(idx + 15).min(lines.len())].join("\n");
                for g in Self::detect_guards_in_snippet(&inline_body) {
                    if !guards.contains(&g) {
                        guards.push(g);
                    }
                }
                if let Some(hg) = handler_guards.get(&handler) {
                    for g in hg {
                        if !guards.contains(g) {
                            guards.push(g.clone());
                        }
                    }
                }

                out.push(Self::build_entry(
                    method,
                    path,
                    handler,
                    file_path,
                    line_no,
                    "express/fastify",
                    guards,
                    inline_body.to_ascii_lowercase().contains("public_route"),
                ));
            }
        }
    }

    fn extract_python_routes(
        file_path: &str,
        content: &str,
        handler_guards: &HashMap<String, Vec<String>>,
        out: &mut Vec<RouteAuthEntry>,
    ) {
        let lines: Vec<&str> = content.lines().collect();
        // Router-level FastAPI `APIRouter(dependencies=[Depends(verify_token)])`
        let mut router_level_guards: Vec<String> = Vec::new();
        if content.contains("APIRouter(") {
            for line in &lines {
                if line.contains("APIRouter(") && line.contains("Depends(") {
                    for caps in re_py_depends().captures_iter(line) {
                        let g = caps[1].to_string();
                        if Self::is_auth_like_identifier(&g) && !router_level_guards.contains(&g) {
                            router_level_guards.push(g);
                        }
                    }
                }
            }
        }

        for (idx, &line) in lines.iter().enumerate() {
            let line_no = idx + 1;
            let trimmed = line.trim();
            if trimmed.starts_with('#') {
                continue;
            }
            if let Some(caps) = re_py_route().captures(trimmed) {
                let raw_method = caps[1].to_ascii_uppercase();
                let path = caps[2].to_string();
                let tail = &caps[3];
                let method = if raw_method == "ROUTE" {
                    if tail.contains("POST") {
                        "POST".to_string()
                    } else if tail.contains("DELETE") {
                        "DELETE".to_string()
                    } else if tail.contains("PUT") {
                        "PUT".to_string()
                    } else if tail.contains("PATCH") {
                        "PATCH".to_string()
                    } else {
                        "GET".to_string()
                    }
                } else {
                    raw_method
                };

                let mut guards = router_level_guards.clone();
                // Decorator `dependencies=[Depends(...)]`
                for dcap in re_py_depends().captures_iter(tail) {
                    let g = dcap[1].to_string();
                    if Self::is_auth_like_identifier(&g) && !guards.contains(&g) {
                        guards.push(g);
                    }
                }

                // Scan adjacent decorators (above/below) & function signature + body
                let dec_start = idx.saturating_sub(4);
                let dec_end = (idx + 6).min(lines.len());
                let mut handler = "handler".to_string();
                for &dline in &lines[dec_start..dec_end] {
                    if let Some(gcap) = re_py_decorator_guard().captures(dline) {
                        let g = gcap[1].to_string();
                        if !guards.contains(&g) {
                            guards.push(g);
                        }
                    }
                    if let Some(fcap) = re_py_def().captures(dline) {
                        handler = fcap[1].to_string();
                        for dep in re_py_depends().captures_iter(&fcap[2]) {
                            let g = dep[1].to_string();
                            if Self::is_auth_like_identifier(&g) && !guards.contains(&g) {
                                guards.push(g);
                            }
                        }
                    }
                }

                // Check multiline signature / body
                let body_window = lines[idx..(idx + 18).min(lines.len())].join("\n");
                for dep in re_py_depends().captures_iter(&body_window) {
                    let g = dep[1].to_string();
                    if Self::is_auth_like_identifier(&g) && !guards.contains(&g) {
                        guards.push(g);
                    }
                }
                for g in Self::detect_guards_in_snippet(&body_window) {
                    if !guards.contains(&g) {
                        guards.push(g);
                    }
                }
                if let Some(hg) = handler_guards.get(&handler) {
                    for g in hg {
                        if !guards.contains(g) {
                            guards.push(g.clone());
                        }
                    }
                }

                out.push(Self::build_entry(
                    method,
                    path,
                    handler,
                    file_path,
                    line_no,
                    "fastapi/flask",
                    guards,
                    body_window.to_ascii_lowercase().contains("allow_anonymous"),
                ));
            }
        }
    }

    fn extract_php_routes(
        file_path: &str,
        content: &str,
        handler_guards: &HashMap<String, Vec<String>>,
        out: &mut Vec<RouteAuthEntry>,
    ) {
        let lines: Vec<&str> = content.lines().collect();
        let mut group_middleware_depth: Vec<(i32, Vec<String>)> = Vec::new();
        let mut brace_depth: i32 = 0;

        for (idx, &line) in lines.iter().enumerate() {
            let line_no = idx + 1;
            let trimmed = line.trim();
            if trimmed.starts_with("//") || trimmed.starts_with('#') && !trimmed.starts_with("#[") {
                continue;
            }

            if trimmed.contains("Route::middleware(") && trimmed.contains("group(") {
                let mut mws = Vec::new();
                for mcap in re_php_middleware().captures_iter(trimmed) {
                    let mw = mcap[1].to_string();
                    if Self::is_auth_like_identifier(&mw) {
                        mws.push(mw);
                    }
                }
                if !mws.is_empty() {
                    group_middleware_depth.push((brace_depth, mws));
                }
            }

            // Laravel Route::get/post/...
            if let Some(caps) = re_php_laravel_route().captures(trimmed) {
                let method = caps[1].to_ascii_uppercase();
                let path = caps[2].to_string();
                let tail = &caps[3];
                let mut guards: Vec<String> = group_middleware_depth
                    .iter()
                    .flat_map(|(_, mws)| mws.iter().cloned())
                    .collect();
                for mcap in re_php_middleware().captures_iter(tail) {
                    let mw = mcap[1].to_string();
                    if Self::is_auth_like_identifier(&mw) && !guards.contains(&mw) {
                        guards.push(mw);
                    }
                }
                let handler = tail
                    .split(',')
                    .next()
                    .unwrap_or("closure")
                    .trim()
                    .trim_matches(|c| c == '\'' || c == '"' || c == '[' || c == ']')
                    .to_string();
                if let Some(hg) = handler_guards.get(&handler) {
                    for g in hg {
                        if !guards.contains(g) {
                            guards.push(g.clone());
                        }
                    }
                }
                out.push(Self::build_entry(
                    method,
                    path,
                    handler,
                    file_path,
                    line_no,
                    "laravel",
                    guards,
                    false,
                ));
            }

            // Symfony #[Route('/admin/...')]
            if let Some(caps) = re_php_symfony_route().captures(trimmed) {
                let path = caps[1].to_string();
                let opts = &caps[2];
                let method = if opts.contains("POST") {
                    "POST"
                } else if opts.contains("DELETE") {
                    "DELETE"
                } else if opts.contains("PUT") {
                    "PUT"
                } else if opts.contains("PATCH") {
                    "PATCH"
                } else {
                    "GET"
                }
                .to_string();

                let window = lines[idx.saturating_sub(3)..(idx + 15).min(lines.len())].join("\n");
                let mut guards = Self::detect_guards_in_snippet(&window);
                for gcap in re_php_is_granted().captures_iter(&window) {
                    let g = format!("IsGranted({})", &gcap[1]);
                    if !guards.contains(&g) {
                        guards.push(g);
                    }
                }
                out.push(Self::build_entry(
                    method,
                    path,
                    "controller_action".to_string(),
                    file_path,
                    line_no,
                    "symfony",
                    guards,
                    false,
                ));
            }

            let open_b = trimmed.matches('{').count() as i32;
            let close_b = trimmed.matches('}').count() as i32;
            brace_depth += open_b - close_b;
            group_middleware_depth.retain(|(d, _)| brace_depth > *d);
        }
    }

    fn extract_csharp_routes(file_path: &str, content: &str, out: &mut Vec<RouteAuthEntry>) {
        let lines: Vec<&str> = content.lines().collect();
        let mut controller_prefix = String::new();
        let mut class_authorize = false;

        for (idx, &line) in lines.iter().enumerate() {
            let line_no = idx + 1;
            let trimmed = line.trim();
            if trimmed.starts_with("//") {
                continue;
            }
            if let Some(caps) = re_cs_class_route().captures(trimmed) {
                controller_prefix = format!("/{}", caps[1].trim_start_matches('/'));
            }
            if trimmed.starts_with("[Authorize")
                && idx + 5 < lines.len()
                && lines[idx..(idx + 5).min(lines.len())]
                    .iter()
                    .any(|l| l.contains("class "))
            {
                class_authorize = true;
            }

            if let Some(caps) = re_cs_http_attr().captures(trimmed) {
                let method = caps[1].to_ascii_uppercase();
                let sub = caps.get(2).map(|m| m.as_str()).unwrap_or("");
                let full_path = if sub.starts_with('/') {
                    sub.to_string()
                } else if controller_prefix.is_empty() {
                    format!("/{}", sub)
                } else if sub.is_empty() {
                    controller_prefix.clone()
                } else {
                    format!("{}/{}", controller_prefix.trim_end_matches('/'), sub)
                };

                let attr_window =
                    lines[idx.saturating_sub(4)..(idx + 5).min(lines.len())].join("\n");
                let is_allow_anon = attr_window.contains("[AllowAnonymous");
                let mut guards = Vec::new();
                if !is_allow_anon && (class_authorize || attr_window.contains("[Authorize")) {
                    guards.push("Authorize".to_string());
                }

                out.push(Self::build_entry(
                    method,
                    full_path,
                    "action".to_string(),
                    file_path,
                    line_no,
                    "aspnet",
                    guards,
                    is_allow_anon,
                ));
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_entry(
        method: String,
        path: String,
        handler: String,
        file_path: &str,
        line_number: usize,
        framework: &str,
        auth_guards: Vec<String>,
        explicit_public: bool,
    ) -> RouteAuthEntry {
        let normalized_path = if path.starts_with('/') {
            path
        } else {
            format!("/{}", path)
        };
        let group_prefix = Self::normalize_group_prefix(&normalized_path);
        let is_mutating = matches!(method.as_str(), "POST" | "PUT" | "DELETE" | "PATCH");
        let is_public_exempt = explicit_public || Self::is_public_route(&normalized_path);
        let is_sensitive_prefix = Self::is_sensitive_route(&normalized_path);

        RouteAuthEntry {
            method,
            path: normalized_path,
            group_prefix,
            handler,
            file_path: file_path.to_string(),
            line_number,
            framework: framework.to_string(),
            auth_guards,
            is_public_exempt,
            is_mutating,
            is_sensitive_prefix,
            is_outlier: false,
            risk_reason: None,
        }
    }

    /// Computes normalized route group prefix (up to 2 static segments, e.g. `/api/admin/users/:id` -> `/api/admin`).
    fn normalize_group_prefix(path: &str) -> String {
        let segs: Vec<&str> = path
            .split('/')
            .filter(|s| {
                !s.is_empty()
                    && !s.starts_with(':')
                    && !s.starts_with('{')
                    && !s.starts_with('<')
                    && !s.starts_with('[')
            })
            .collect();
        match segs.len() {
            0 => "/".to_string(),
            1 => format!("/{}", segs[0].to_ascii_lowercase()),
            _ => format!(
                "/{}/{}",
                segs[0].to_ascii_lowercase(),
                segs[1].to_ascii_lowercase()
            ),
        }
    }

    fn is_public_route(path: &str) -> bool {
        let lower = path.to_ascii_lowercase();
        lower == "/"
            || lower.contains("/health")
            || lower.contains("/ready")
            || lower.contains("/ping")
            || lower.contains("/status")
            || lower.contains("/metrics")
            || lower.contains("/login")
            || lower.contains("/signin")
            || lower.contains("/signup")
            || lower.contains("/register")
            || lower.contains("/logout")
            || lower.contains("/auth/")
            || lower.contains("/oauth")
            || lower.contains("/callback")
            || lower.contains("/public/")
            || lower.contains("/static/")
            || lower.contains("/assets/")
            || lower.contains("/favicon")
            || lower.contains("/openapi")
            || lower.contains("/swagger")
            || lower.contains("/docs")
            || lower.contains("/webhook")
    }

    fn is_sensitive_route(path: &str) -> bool {
        let lower = path.to_ascii_lowercase();
        [
            "/admin",
            "/billing",
            "/payment",
            "/payout",
            "/transfer",
            "/withdraw",
            "/export",
            "/users",
            "/roles",
            "/permissions",
            "/keys",
            "/tokens",
            "/secrets",
            "/config",
            "/settings",
            "/delete",
            "/internal",
        ]
        .iter()
        .any(|kw| lower.contains(kw))
    }

    fn is_auth_like_identifier(name: &str) -> bool {
        let lower = name.to_ascii_lowercase();
        [
            "auth",
            "login",
            "admin",
            "jwt",
            "token",
            "session",
            "user",
            "guard",
            "perm",
            "role",
            "rbac",
            "acl",
            "csrf",
            "verify",
            "protect",
            "require_",
            "ensure_",
            "check_",
            "is_granted",
            "sanctum",
            "passport",
        ]
        .iter()
        .any(|kw| lower.contains(kw))
    }

    fn detect_guards_in_snippet(snippet: &str) -> Vec<String> {
        let lower = snippet.to_ascii_lowercase();
        let known_guards: &[(&str, &str)] = &[
            ("local_guard_middleware", "local_guard_middleware"),
            ("localguard", "LocalGuard"),
            ("require_admin", "require_admin"),
            ("requireadmin", "requireAdmin"),
            ("require_auth", "require_auth"),
            ("requireauth", "requireAuth"),
            ("authenticate", "authenticate"),
            ("verify_jwt", "verify_jwt"),
            ("verifyjwt", "verifyJwt"),
            ("verify_token", "verify_token"),
            ("verifytoken", "verifyToken"),
            ("get_current_user", "get_current_user"),
            ("get_current_admin", "get_current_admin"),
            ("current_user", "current_user"),
            ("login_required", "login_required"),
            ("jwt_required", "jwt_required"),
            ("requires_auth", "requires_auth"),
            ("check_permission", "check_permission"),
            ("has_role", "has_role"),
            ("ensure_authenticated", "ensure_authenticated"),
            ("is_authenticated", "is_authenticated"),
            ("is_admin", "is_admin"),
            ("authmiddleware", "authMiddleware"),
            ("auth_middleware", "auth_middleware"),
            ("authguard", "AuthGuard"),
            ("auth_guard", "auth_guard"),
            ("gate::allows", "Gate::allows"),
            ("authorize(", "authorize"),
            ("auth::user", "Auth::user"),
            ("req.user", "req.user"),
            ("ctx.auth", "ctx.auth"),
            ("claims:", "JwtClaims"),
            ("authuser", "AuthUser"),
        ];

        let mut seen: HashSet<&'static str> = HashSet::new();
        let mut found = Vec::new();
        for &(needle, label) in known_guards {
            if lower.contains(needle) && seen.insert(label) {
                found.push(label.to_string());
            }
        }
        found
    }

    fn find_next_fn_name(lines: &[&str]) -> Option<String> {
        for line in lines {
            if let Some(caps) = re_fn_header().captures(line) {
                if let Some(m) = caps
                    .get(1)
                    .or_else(|| caps.get(2))
                    .or_else(|| caps.get(3))
                    .or_else(|| caps.get(4))
                {
                    return Some(m.as_str().to_string());
                }
            }
        }
        None
    }

    fn extract_first_quoted_path(expr: &str) -> Option<String> {
        for quote in ['"', '\'', '`'] {
            if let Some(start) = expr.find(quote) {
                let rest = &expr[start + 1..];
                if let Some(end) = rest.find(quote) {
                    let candidate = &rest[..end];
                    if candidate.starts_with('/') {
                        return Some(candidate.to_string());
                    }
                }
            }
        }
        None
    }
}
