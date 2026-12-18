use core_graph::bubble::CveAnomalyRecord;
use core_graph::graph::AetherGraph;
use security_linter::{SecretGuard, SecretMasker};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::OnceLock;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SastTriageEntry {
    pub id: String,
    pub verdict: String, // "false_positive" | "confirmed" | "wont_fix" | "fixed"
    pub rule_id: String,
    pub cwe_id: String,
    pub file_path: String,
    pub line_number: usize,
    pub justification: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sanitizer_symbol: Option<String>,
    #[serde(default)]
    pub registered_sanitizer: bool,
    pub agent_name: String,
    pub timestamp: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SastFindingKey {
    pub file_path: String,
    pub line_number: usize,
    pub rule_id: String,
    pub cwe_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SastFindingSnapshot {
    pub key: SastFindingKey,
    pub severity: String,
    pub symbol: String,
    pub message: String,
    pub remediation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub taint_chain: Option<String>,
    pub is_reachable: bool,
}

static MCP_SAST_BASELINES: OnceLock<parking_lot::Mutex<HashMap<String, Vec<SastFindingSnapshot>>>> =
    OnceLock::new();

fn baseline_store() -> &'static parking_lot::Mutex<HashMap<String, Vec<SastFindingSnapshot>>> {
    MCP_SAST_BASELINES.get_or_init(|| parking_lot::Mutex::new(HashMap::new()))
}

fn triage_file_path(project_root: &Path) -> std::path::PathBuf {
    project_root.join(".aether").join("sast_triage.json")
}

pub fn load_triage_entries(project_root: &Path) -> Vec<SastTriageEntry> {
    let p = triage_file_path(project_root);
    std::fs::read_to_string(&p)
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<SastTriageEntry>>(&s).ok())
        .unwrap_or_default()
}

pub fn save_triage_entry(project_root: &Path, entry: SastTriageEntry) -> Result<Vec<SastTriageEntry>, String> {
    let mut entries = load_triage_entries(project_root);
    let norm_fp = entry.file_path.replace('\\', "/").to_lowercase();
    if let Some(pos) = entries.iter().position(|e| {
        e.file_path.replace('\\', "/").to_lowercase() == norm_fp
            && e.line_number == entry.line_number
            && e.rule_id.eq_ignore_ascii_case(&entry.rule_id)
    }) {
        entries[pos] = entry;
    } else {
        entries.insert(0, entry);
    }
    let dir = project_root.join(".aether");
    std::fs::create_dir_all(&dir).map_err(|e| format!("Impossible de créer .aether : {}", e))?;
    let serialized = serde_json::to_string_pretty(&entries)
        .map_err(|e| format!("Erreur sérialisation triage : {}", e))?;
    std::fs::write(triage_file_path(project_root), serialized)
        .map_err(|e| format!("Erreur écriture sast_triage.json : {}", e))?;
    Ok(entries)
}

pub fn register_triage_sanitizer_plugin(
    project_root: &Path,
    sanitizer_name: &str,
    pattern: &str,
    cwe_id: &str,
    lang: Option<&str>,
) -> Result<String, String> {
    let plugin_dir = project_root
        .join(".aether")
        .join("plugins")
        .join("ai-triage-sanitizers");
    let yaml_path = plugin_dir.join("plugin.yaml");

    let mut manifest: security_linter::plugin::PluginManifest = if yaml_path.exists() {
        let raw = std::fs::read_to_string(&yaml_path).unwrap_or_default();
        serde_yaml::from_str(&raw).unwrap_or_else(|_| default_triage_plugin_manifest())
    } else {
        default_triage_plugin_manifest()
    };

    let clean_cwe = cwe_id.trim().to_uppercase();
    let target_cwes = if clean_cwe.is_empty() {
        vec![]
    } else {
        vec![clean_cwe]
    };

    let new_san = core_graph::dataflow::SanitizerRule {
        name: sanitizer_name.trim().to_string(),
        target_cwes,
        patterns: vec![pattern.trim().to_string()],
        match_kind: Default::default(),
        language: lang.map(str::to_string),
        neutralizes_all: cwe_id.trim().is_empty(),
    };

    if let Some(pos) = manifest
        .sanitizers
        .iter()
        .position(|s| s.name.eq_ignore_ascii_case(&new_san.name))
    {
        manifest.sanitizers[pos] = new_san;
    } else {
        manifest.sanitizers.push(new_san);
    }

    std::fs::create_dir_all(&plugin_dir)
        .map_err(|e| format!("Impossible de créer {} : {}", plugin_dir.display(), e))?;
    let yaml = serde_yaml::to_string(&manifest)
        .map_err(|e| format!("Erreur YAML plugin sanitizer : {}", e))?;
    std::fs::write(&yaml_path, yaml)
        .map_err(|e| format!("Erreur écriture {} : {}", yaml_path.display(), e))?;
    Ok(yaml_path.to_string_lossy().to_string())
}

fn default_triage_plugin_manifest() -> security_linter::plugin::PluginManifest {
    security_linter::plugin::PluginManifest {
        name: "ai-triage-sanitizers".to_string(),
        version: "1.0.0".to_string(),
        author: Some("AetherSAST AI Triage".to_string()),
        description: Some(
            "Sanitizers déclaratifs certifiés lors de la boucle de triage IA AetherSAST.".to_string(),
        ),
        enabled: true,
        rules: Vec::new(),
        ..Default::default()
    }
}

pub fn read_masked_file_snippet(
    project_root: &Path,
    file_path: &str,
    line_number: usize,
    radius: usize,
) -> Option<String> {
    let clean = file_path.trim().replace('\\', "/");
    if clean.is_empty() || SecretGuard::is_secret_path(&clean) {
        return None;
    }
    let full = if Path::new(&clean).is_absolute() {
        std::path::PathBuf::from(&clean)
    } else {
        project_root.join(&clean)
    };
    let content = std::fs::read_to_string(&full).ok()?;
    ai_file_bridge::patch_verifier::extract_code_snippet(&content, line_number, radius)
}

pub fn format_taint_chain(anom: &CveAnomalyRecord) -> Option<String> {
    if let Some(ref trace) = anom.taint_trace {
        let mut hops = Vec::new();
        hops.push(format!(
            "SRC:{:?} `{}#{}` ({}:L{})",
            trace.source.source_kind, trace.source.var.name, trace.source.var.version, trace.source.file_path, trace.source.line
        ));
        for step in &trace.steps {
            let san_mark = if step.is_sanitizer {
                format!(" [san:{}]", step.sanitizer_name.as_deref().unwrap_or("guard"))
            } else {
                String::new()
            };
            hops.push(format!(
                "{}#{} -> {}#{} ({}:L{}){}",
                step.from_var.name, step.from_var.version, step.to_var.name, step.to_var.version, step.file_path, step.line, san_mark
            ));
        }
        hops.push(format!(
            "SINK:{:?} `{}#{}` ({}:L{})",
            trace.sink.sink_kind, trace.sink.var.name, trace.sink.var.version, trace.sink.file_path, trace.sink.line
        ));
        let status = if trace.is_sanitized {
            let applied = if trace.applied_sanitizers.is_empty() {
                "guard".to_string()
            } else {
                trace.applied_sanitizers.join(", ")
            };
            format!(" [SANITIZED via {}]", applied)
        } else {
            String::new()
        };
        return Some(format!("{}{}", hops.join(" => "), status));
    }
    if !anom.exploit_path.is_empty() {
        return Some(anom.exploit_path.join(" -> "));
    }
    None
}

pub fn detect_language_from_path(file_path: &str) -> &'static str {
    let ext = Path::new(file_path)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "rs" => "rust",
        "ts" | "tsx" => "typescript",
        "js" | "jsx" | "mjs" | "cjs" => "javascript",
        "svelte" => "svelte",
        "vue" => "vue",
        "py" => "python",
        "php" | "phtml" => "php",
        "java" => "java",
        "cs" => "csharp",
        "sol" | "yul" => "solidity",
        "c" | "h" | "cpp" | "hpp" | "cc" => "cpp",
        "zig" => "zig",
        _ => "generic",
    }
}

pub fn stack_remediation_example(cwe_or_rule: &str, lang: &str) -> Value {
    let upper = cwe_or_rule.to_uppercase();
    if upper.contains("CWE-89") || upper.contains("SQL") {
        let (before, after, principle) = match lang {
            "rust" => (
                "sqlx::query(&format!(\"SELECT * FROM users WHERE id = {}\", user_id))",
                "sqlx::query(\"SELECT * FROM users WHERE id = $1\").bind(user_id)",
                "Requêtes paramétrées obligatoires (sqlx::query / rusqlite params![]), zéro format! SQL.",
            ),
            "python" => (
                "cursor.execute(f\"SELECT * FROM users WHERE id = {user_id}\")",
                "cursor.execute(\"SELECT * FROM users WHERE id = %s\", (user_id,))",
                "Séparer la requête SQL et les paramètres via placeholders DB-API / SQLAlchemy bindparams.",
            ),
            "php" => (
                "$pdo->query(\"SELECT * FROM users WHERE id = \" . $_GET['id']);",
                "$stmt = $pdo->prepare('SELECT * FROM users WHERE id = ?'); $stmt->execute([(int)$_GET['id']]);",
                "Utiliser PDO::prepare + execute avec typage strict des paramètres.",
            ),
            _ => (
                "db.query(`SELECT * FROM users WHERE id = ${req.params.id}`)",
                "db.query('SELECT * FROM users WHERE id = $1', [req.params.id])",
                "Utiliser exclusivement des requêtes préparées / paramètres liés.",
            ),
        };
        return json!({ "cwe": "CWE-89", "language": lang, "principle": principle, "before": before, "after": after });
    }
    if upper.contains("CWE-79") || upper.contains("XSS") {
        let (before, after, principle) = match lang {
            "svelte" => (
                "{@html userComment}",
                "{userComment} // ou {@html DOMPurify.sanitize(userComment)}",
                "L'interpolation Svelte `{expr}` échappe automatiquement ; si HTML requis, passer par DOMPurify.",
            ),
            "typescript" | "javascript" => (
                "el.innerHTML = userInput;",
                "el.textContent = userInput; // ou DOMPurify.sanitize(userInput)",
                "Préférer textContent / API DOM sûres ou sanitizer strict (DOMPurify) avant injection HTML.",
            ),
            "php" => (
                "echo $_GET['q'];",
                "echo htmlspecialchars((string)$_GET['q'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');",
                "Encoder toute sortie HTML avec htmlspecialchars(..., ENT_QUOTES, 'UTF-8').",
            ),
            _ => (
                "render_raw(user_input)",
                "render_escaped(escape_html(user_input))",
                "Échapper systématiquement les entrées non fiables selon le contexte (HTML/attr/JS/URL).",
            ),
        };
        return json!({ "cwe": "CWE-79", "language": lang, "principle": principle, "before": before, "after": after });
    }
    if upper.contains("CWE-22") || upper.contains("PATH") || upper.contains("TRAVERSAL") {
        let (before, after, principle) = match lang {
            "rust" => (
                "let full = base_dir.join(user_rel_path); fs::read_to_string(full)",
                "let clean = PathGuard::validate_client_relative_path(user_rel_path)?; PathGuard::new(&base_dir)?.read_to_string(&clean)",
                "Valider le chemin relatif, canonicaliser et vérifier `starts_with(canonical_root)` (jail containment).",
            ),
            "python" => (
                "open(os.path.join(BASE_DIR, filename))",
                "target = (BASE_DIR / filename).resolve(); assert target.is_relative_to(BASE_DIR.resolve()); open(target)",
                "Résoudre le chemin réel et vérifier strictement `is_relative_to(BASE_DIR.resolve())`.",
            ),
            _ => (
                "path.join(BASE_DIR, req.query.file)",
                "const resolved = path.resolve(BASE_DIR, rel); if (!resolved.startsWith(path.resolve(BASE_DIR) + path.sep)) throw new Error('Forbidden');",
                "Canonicaliser et confiner strictement le chemin cible sous la racine autorisée.",
            ),
        };
        return json!({ "cwe": "CWE-22", "language": lang, "principle": principle, "before": before, "after": after });
    }
    if upper.contains("CWE-78") || upper.contains("CWE-88") || upper.contains("EXEC") || upper.contains("CMD") {
        let (before, after, principle) = match lang {
            "rust" => (
                "Command::new(\"sh\").arg(\"-c\").arg(format!(\"git log {}\", branch))",
                "Command::new(\"git\").args([\"log\", \"--\", validated_branch])",
                "Éviter tout shell (`sh -c` / `cmd /C`), passer les arguments séparément et ajouter `--` contre l'injection d'options.",
            ),
            "python" => (
                "subprocess.run(f\"ls {user_dir}\", shell=True)",
                "subprocess.run([\"ls\", \"--\", safe_dir], shell=False, check=True)",
                "Toujours utiliser `shell=False` avec une liste d'arguments validés par liste blanche.",
            ),
            _ => (
                "exec(`convert ${userArg}`)",
                "execFile('convert', ['--', safeArg])",
                "Bannir `exec`/shell string ; utiliser `execFile`/`spawn` sans shell avec liste blanche.",
            ),
        };
        return json!({ "cwe": "CWE-78", "language": lang, "principle": principle, "before": before, "after": after });
    }
    if upper.contains("CWE-538") || upper.contains("CWE-798") || upper.contains("SECRET") {
        return json!({
            "cwe": "CWE-798",
            "language": lang,
            "principle": "Externaliser tous les secrets via variables d'environnement / coffre (Vault, KMS) et masquer via SecretMasker.",
            "before": "const API_KEY = \"sk_live_...\";",
            "after": "const API_KEY = requireEnv(\"API_KEY\"); // jamais en dur ni dans les logs"
        });
    }
    if upper.contains("OWASP-LLM") || upper.contains("AETHER-AI") || upper.contains("PROMPT") {
        let (before, after, principle) = match lang {
            "python" => (
                "system_prompt = f\"You are helpful. User context: {user_input}\"",
                "messages = [{\"role\": \"system\", \"content\": STATIC_SYSTEM_PROMPT}, {\"role\": \"user\", \"content\": sanitize_prompt(user_input)}]",
                "Séparer strictement les instructions système immuables des données utilisateur/RAG et valider toute sortie LLM par allowlist avant exécution d'outil.",
            ),
            "rust" => (
                "let prompt = format!(\"{STATIC_SYS}\\n{user_input}\"); Command::new(\"sh\").arg(\"-c\").arg(llm_output)",
                "validate_tool_args(&tool_call)?; allowlist_command(&tool_call.cmd, &tool_call.args)?;",
                "Ne jamais interpoler d'entrée non fiable dans un system prompt ni passer une sortie LLM à un shell ; appliquer allowlist + validation de schéma.",
            ),
            _ => (
                "const system_prompt = `System: ${req.body.user_input}`; eval(llm_output);",
                "const messages = [{ role: 'system', content: STATIC_PROMPT }, { role: 'user', content: sanitize_prompt(req.body.user_input) }];",
                "Garder le system prompt statique et traiter toute sortie LLM ou description d'outil MCP comme une entrée non fiable.",
            ),
        };
        return json!({ "cwe": "OWASP-LLM / AETHER-AI", "language": lang, "principle": principle, "before": before, "after": after });
    }
    if upper.contains("CWE-862") || upper.contains("CWE-306") || upper.contains("AUTHZ") {
        let (before, after, principle) = match lang {
            "rust" => (
                ".route(\"/api/admin/export\", post(export_all))",
                ".route(\"/api/admin/export\", post(export_all).route_layer(middleware::from_fn(require_admin)))",
                "Appliquer systématiquement le garde d'autorisation du groupe de routes (middleware / route_layer / extracteur AuthUser).",
            ),
            "python" => (
                "@router.post(\"/api/admin/export\")\nasync def export_all(): ...",
                "@router.post(\"/api/admin/export\")\nasync def export_all(admin = Depends(get_current_admin)): ...",
                "Exiger une dépendance d'authentification et de rôle (Depends(get_current_admin) / @login_required) sur chaque route sensible.",
            ),
            _ => (
                "router.post('/api/admin/export', exportAll);",
                "router.post('/api/admin/export', requireAuth, requireAdmin, exportAll);",
                "Protéger chaque endpoint sensible ou mutatif par les mêmes middlewares d'authentification/RBAC que ses routes paires.",
            ),
        };
        return json!({ "cwe": "CWE-862 / CWE-306", "language": lang, "principle": principle, "before": before, "after": after });
    }
    json!({
        "cwe": cwe_or_rule,
        "language": lang,
        "principle": "Valider les entrées par liste blanche, isoler les frontières de confiance et appliquer un sanitizer spécifique au puits cible.",
        "before": "sink(untrusted_input)",
        "after": "sink(validate_and_sanitize(untrusted_input)?)"
    })
}

pub fn discover_repo_sanitizers(graph: &AetherGraph, cwe_or_rule: &str) -> Vec<Value> {
    let upper = cwe_or_rule.to_uppercase();
    let mut keywords: Vec<&str> = vec![
        "sanitize", "escape", "validate", "guard", "mask", "verify", "clean_path", "safe_",
    ];
    if upper.contains("CWE-22") || upper.contains("PATH") {
        keywords.extend(["pathguard", "resolve_write_target", "validate_client_relative_path", "confin"]);
    } else if upper.contains("CWE-79") || upper.contains("XSS") {
        keywords.extend(["escape_html", "escape_xml", "dompurify", "encode"]);
    } else if upper.contains("CWE-89") || upper.contains("SQL") {
        keywords.extend(["prepare", "bind", "param", "query"]);
    } else if upper.contains("CWE-538") || upper.contains("CWE-798") || upper.contains("SECRET") {
        keywords.extend(["secretguard", "secretmasker", "redact", "mask_text"]);
    } else if upper.contains("OWASP-LLM") || upper.contains("AETHER-AI") || upper.contains("PROMPT") {
        keywords.extend(["prompt_guard", "sanitize_prompt", "allowlist", "validate_tool"]);
    } else if upper.contains("CWE-862") || upper.contains("CWE-306") || upper.contains("AUTHZ") {
        keywords.extend(["require_auth", "require_admin", "verify_jwt", "local_guard", "authorize", "authenticate", "get_current_user"]);
    }

    let mut found: Vec<(usize, Value)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for node in &graph.nodes {
        if node.is_file || SecretGuard::is_secret_path(&node.file_path) {
            continue;
        }
        let name_l = node.name.to_lowercase();
        let path_l = node.file_path.to_lowercase();
        if path_l.contains("test") {
            continue;
        }
        let score: usize = keywords
            .iter()
            .enumerate()
            .filter(|(_, kw)| name_l.contains(*kw))
            .map(|(idx, _)| if idx >= 8 { 5 } else { 2 })
            .sum();
        if score > 0 && seen.insert(format!("{}:{}", node.file_path, node.name)) {
            found.push((
                score,
                json!({
                    "symbol": node.name,
                    "file_path": node.file_path,
                    "line": node.line_number,
                    "layer": node.layer
                }),
            ));
        }
    }

    found.sort_by(|a, b| b.0.cmp(&a.0));
    found.into_iter().take(8).map(|(_, v)| v).collect()
}

pub fn collect_structured_violations(
    project_root: &Path,
    g: &AetherGraph,
    severity_filter: Option<&str>,
    cwe_filter: Option<&str>,
    file_filter: Option<&str>,
    limit: usize,
) -> (String, Value) {
    let sev_opt = severity_filter.map(|s| s.trim().to_uppercase());
    let cwe_opt = cwe_filter.map(|s| s.trim().to_uppercase());
    let file_opt = file_filter.map(|s| s.trim().to_lowercase());

    let triaged = load_triage_entries(project_root);
    let mut items: Vec<Value> = Vec::new();
    let mut seen: HashSet<(String, usize, String)> = HashSet::new();

    for n in &g.nodes {
        if SecretGuard::is_secret_path(&n.file_path) {
            continue;
        }
        if let Some(ref fp) = file_opt {
            if !fp.is_empty() && !n.file_path.to_lowercase().contains(fp) && !n.name.to_lowercase().contains(fp) {
                continue;
            }
        }

        for anom in &n.metadata.cve_anomalies {
            if let Some(ref s) = sev_opt {
                if s != "ALL" && !anom.severity.to_uppercase().contains(s) {
                    continue;
                }
            }
            if let Some(ref c) = cwe_opt {
                if !c.is_empty() && !anom.cve_id.to_uppercase().contains(c) && !anom.rule_id.to_uppercase().contains(c) {
                    continue;
                }
            }
            let dedup_key = (
                anom.file_path.replace('\\', "/").to_lowercase(),
                anom.line_number,
                anom.rule_id.to_uppercase(),
            );
            if !seen.insert(dedup_key.clone()) {
                continue;
            }

            let triage_match = triaged.iter().find(|t| {
                t.file_path.replace('\\', "/").to_lowercase() == dedup_key.0
                    && t.line_number == dedup_key.1
                    && t.rule_id.eq_ignore_ascii_case(&anom.rule_id)
            });

            let snippet = read_masked_file_snippet(project_root, &anom.file_path, anom.line_number, 2);
            let taint_chain = format_taint_chain(anom);

            items.push(json!({
                "severity": anom.severity,
                "rule_id": anom.rule_id,
                "cwe_id": anom.cve_id,
                "file_path": anom.file_path,
                "line_number": anom.line_number,
                "symbol": n.name,
                "message": SecretMasker::mask_text(&anom.message),
                "remediation": anom.remediation,
                "is_reachable": anom.is_reachable,
                "taint_chain": taint_chain,
                "code_snippet": snippet,
                "triage": triage_match.map(|t| json!({
                    "verdict": t.verdict,
                    "justification": t.justification,
                    "agent_name": t.agent_name
                }))
            }));
        }
    }

    let total = items.len();
    let capped: Vec<Value> = items.into_iter().take(limit.clamp(1, 50)).collect();

    let structured = json!({
        "total_violations": total,
        "returned": capped.len(),
        "violations": capped
    });

    if total == 0 {
        return (
            "✅ Aucune violation de sécurité ne correspond aux filtres demandés.".to_string(),
            structured,
        );
    }

    let mut md = format!("🛡️ **Audit des Violations SAST/CWE ({} total, {} affichées) :**\n\n", total, capped.len());
    for v in &capped {
        let sev = v["severity"].as_str().unwrap_or("HIGH");
        let icon = match sev {
            "CRITICAL" => "🔴",
            "HIGH" => "🟠",
            "MEDIUM" => "🟡",
            _ => "⚪",
        };
        let reach = if v["is_reachable"].as_bool().unwrap_or(false) { " [🔥 REACHABLE]" } else { "" };
        let triage_tag = v.get("triage").and_then(|t| t.get("verdict")).and_then(|s| s.as_str())
            .map(|verdict| format!(" [TRIAGE: {}]", verdict.to_uppercase()))
            .unwrap_or_default();
        md.push_str(&format!(
            "- {} **[{}] {}** (`{}`) dans `{}:{}` (symbole: `{}`){}{}\n  - *Problème :* {}\n",
            icon,
            sev,
            v["cwe_id"].as_str().unwrap_or(""),
            v["rule_id"].as_str().unwrap_or(""),
            v["file_path"].as_str().unwrap_or(""),
            v["line_number"].as_u64().unwrap_or(0),
            v["symbol"].as_str().unwrap_or(""),
            reach,
            triage_tag,
            v["message"].as_str().unwrap_or("")
        ));
        if let Some(chain) = v["taint_chain"].as_str() {
            md.push_str(&format!("  - *Taint / Exploit :* `{}`\n", chain));
        }
        if let Some(snip) = v["code_snippet"].as_str() {
            md.push_str("  - *Extrait :*\n```text\n");
            md.push_str(snip);
            md.push_str("\n```\n");
        }
        md.push_str(&format!("  - *Remédiation :* {}\n\n", v["remediation"].as_str().unwrap_or("")));
    }

    (md, structured)
}

pub fn compute_sast_diff_payload(project_root: &Path, g: &AetherGraph) -> Value {
    let key_str = project_root
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();

    let mut current_map: HashMap<SastFindingKey, SastFindingSnapshot> = HashMap::new();
    for n in &g.nodes {
        if SecretGuard::is_secret_path(&n.file_path) {
            continue;
        }
        for anom in &n.metadata.cve_anomalies {
            let k = SastFindingKey {
                file_path: anom.file_path.replace('\\', "/"),
                line_number: anom.line_number,
                rule_id: anom.rule_id.clone(),
                cwe_id: anom.cve_id.clone(),
            };
            current_map.entry(k.clone()).or_insert_with(|| SastFindingSnapshot {
                key: k,
                severity: anom.severity.clone(),
                symbol: n.name.clone(),
                message: SecretMasker::mask_text(&anom.message),
                remediation: anom.remediation.clone(),
                taint_chain: format_taint_chain(anom),
                is_reachable: anom.is_reachable,
            });
        }
    }

    let current_vec: Vec<SastFindingSnapshot> = current_map.values().cloned().collect();
    let mut store = baseline_store().lock();
    let prev_opt = store.insert(key_str, current_vec.clone());

    let triaged = load_triage_entries(project_root);
    let fp_count = triaged.iter().filter(|t| t.verdict == "false_positive").count();

    match prev_opt {
        None => {
            let sample: Vec<Value> = current_vec
                .iter()
                .take(25)
                .map(|f| {
                    json!({
                        "severity": f.severity,
                        "rule_id": f.key.rule_id,
                        "cwe_id": f.key.cwe_id,
                        "file_path": f.key.file_path,
                        "line_number": f.key.line_number,
                        "symbol": f.symbol,
                        "message": f.message,
                        "is_reachable": f.is_reachable,
                        "taint_chain": f.taint_chain,
                        "code_snippet": read_masked_file_snippet(project_root, &f.key.file_path, f.key.line_number, 2)
                    })
                })
                .collect();
            json!({
                "status": "baseline_initialized",
                "project_path": project_root.to_string_lossy(),
                "total_active": current_vec.len(),
                "new_count": current_vec.len(),
                "resolved_count": 0,
                "triaged_false_positives": fp_count,
                "new_findings": sample,
                "resolved_findings": []
            })
        }
        Some(prev_vec) => {
            let prev_keys: HashSet<&SastFindingKey> = prev_vec.iter().map(|f| &f.key).collect();
            let curr_keys: HashSet<&SastFindingKey> = current_map.keys().collect();

            let new_findings: Vec<Value> = current_vec
                .iter()
                .filter(|f| !prev_keys.contains(&f.key))
                .take(25)
                .map(|f| {
                    json!({
                        "severity": f.severity,
                        "rule_id": f.key.rule_id,
                        "cwe_id": f.key.cwe_id,
                        "file_path": f.key.file_path,
                        "line_number": f.key.line_number,
                        "symbol": f.symbol,
                        "message": f.message,
                        "remediation": f.remediation,
                        "is_reachable": f.is_reachable,
                        "taint_chain": f.taint_chain,
                        "code_snippet": read_masked_file_snippet(project_root, &f.key.file_path, f.key.line_number, 2)
                    })
                })
                .collect();

            let resolved_findings: Vec<Value> = prev_vec
                .iter()
                .filter(|f| !curr_keys.contains(&f.key))
                .take(25)
                .map(|f| {
                    json!({
                        "severity": f.severity,
                        "rule_id": f.key.rule_id,
                        "cwe_id": f.key.cwe_id,
                        "file_path": f.key.file_path,
                        "line_number": f.key.line_number,
                        "symbol": f.symbol
                    })
                })
                .collect();

            json!({
                "status": "delta",
                "project_path": project_root.to_string_lossy(),
                "total_active": current_vec.len(),
                "new_count": new_findings.len(),
                "resolved_count": resolved_findings.len(),
                "triaged_false_positives": fp_count,
                "new_findings": new_findings,
                "resolved_findings": resolved_findings
            })
        }
    }
}
