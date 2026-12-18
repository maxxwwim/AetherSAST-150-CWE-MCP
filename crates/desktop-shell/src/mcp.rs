#[path = "mcp_catalog.rs"]
mod mcp_catalog;
pub use mcp_catalog::*;

#[path = "mcp_sast_dialogue.rs"]
mod mcp_sast_dialogue;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use security_linter::{SecretGuard, SecretMasker};

#[derive(Deserialize)]
#[allow(dead_code)]
pub(crate) struct JsonRpcRequest {
    pub(crate) jsonrpc: String,
    pub(crate) id: Option<Value>,
    pub(crate) method: String,
    pub(crate) params: Option<Value>,
}

#[derive(Serialize)]
pub(crate) struct JsonRpcResponse {
    pub(crate) jsonrpc: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) id: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) error: Option<Value>,
}

pub fn check_server_listening(port: u16) -> bool {
    use std::net::{SocketAddr, TcpStream};
    use std::time::Duration;
    if let Ok(addr) = format!("127.0.0.1:{}", port).parse::<SocketAddr>() {
        TcpStream::connect_timeout(&addr, Duration::from_millis(150)).is_ok()
    } else {
        false
    }
}

static MCP_SUBSCRIBED_RESOURCES: std::sync::OnceLock<parking_lot::Mutex<std::collections::HashSet<String>>> =
    std::sync::OnceLock::new();

fn subscribed_resources() -> &'static parking_lot::Mutex<std::collections::HashSet<String>> {
    MCP_SUBSCRIBED_RESOURCES.get_or_init(|| parking_lot::Mutex::new(std::collections::HashSet::new()))
}

#[allow(dead_code)]
pub async fn run_mcp_stdio_loop(port: u16, path: &str) -> Result<(), Box<dyn std::error::Error>> {
    use std::sync::Arc;
    let stdout_lock = Arc::new(parking_lot::Mutex::new(io::stdout()));

    // Background push notifier for MCP `resources/subscribe` (aether://chat/inbox, aether://sast/diff, etc.)
    if port > 0 {
        let notif_stdout = stdout_lock.clone();
        tokio::spawn(async move {
            let mut last_graph_ver: u64 = 0;
            let mut last_chat_len: usize = 0;
            loop {
                tokio::time::sleep(tokio::time::Duration::from_millis(1500)).await;
                let subs: Vec<String> = subscribed_resources().lock().iter().cloned().collect();
                if subs.is_empty() {
                    continue;
                }

                let watches_graph = subs.iter().any(|u| {
                    u == "aether://sast/diff"
                        || u == "aether://graph/summary"
                        || u == "aether://audit/live"
                });
                let watches_chat = subs
                    .iter()
                    .any(|u| u == "aether://chat/inbox" || u == "aether://agents/swarm");

                if watches_graph {
                    if let Ok(ver_val) = send_http_request(port, "GET", "/api/graph/version", None).await {
                        let v = ver_val.get("version").and_then(|x| x.as_u64()).unwrap_or(0);
                        if last_graph_ver > 0 && v != last_graph_ver {
                            let mut out = notif_stdout.lock();
                            for uri in &subs {
                                if uri == "aether://sast/diff"
                                    || uri == "aether://graph/summary"
                                    || uri == "aether://audit/live"
                                {
                                    let notif = json!({
                                        "jsonrpc": "2.0",
                                        "method": "notifications/resources/updated",
                                        "params": { "uri": uri }
                                    });
                                    let _ = writeln!(out, "{}", notif);
                                }
                            }
                            let _ = out.flush();
                        }
                        if v > 0 {
                            last_graph_ver = v;
                        }
                    }
                }

                if watches_chat {
                    if let Ok(chat_val) = send_http_request(port, "GET", "/api/ai/chat", None).await {
                        let count = chat_val
                            .get("messages")
                            .and_then(|m| m.as_array())
                            .map(|a| a.len())
                            .unwrap_or(0);
                        if last_chat_len > 0 && count != last_chat_len {
                            let mut out = notif_stdout.lock();
                            for uri in &subs {
                                if uri == "aether://chat/inbox" || uri == "aether://agents/swarm" {
                                    let notif = json!({
                                        "jsonrpc": "2.0",
                                        "method": "notifications/resources/updated",
                                        "params": { "uri": uri }
                                    });
                                    let _ = writeln!(out, "{}", notif);
                                }
                            }
                            let _ = out.flush();
                        }
                        last_chat_len = count;
                    }
                }
            }
        });
    }

    let stdin = io::stdin();
    let reader = stdin.lock();

    for line in reader.lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => break,
        };

        let trimmed = line.trim().trim_start_matches('\u{feff}');
        if trimmed.is_empty() {
            continue;
        }

        let req: JsonRpcRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(e) => {
                let err_res = JsonRpcResponse {
                    jsonrpc: "2.0".to_string(),
                    id: None,
                    result: None,
                    error: Some(json!({ "code": -32700, "message": format!("Parse error: {}", e) })),
                };
                let mut out = stdout_lock.lock();
                let _ = writeln!(out, "{}", serde_json::to_string(&err_res).unwrap_or_default());
                let _ = out.flush();
                continue;
            }
        };

        let resp = handle_mcp_request(req, port, path).await;
        if let Some(res) = resp {
            let mut out = stdout_lock.lock();
            let _ = writeln!(out, "{}", serde_json::to_string(&res).unwrap_or_default());
            let _ = out.flush();
        }
    }

    Ok(())
}

pub const MCP_AGENT_PALETTE: &[&str] = &[
    "#38bdf8", // Cyan (Sky)
    "#c084fc", // Purple
    "#34d399", // Emerald
    "#f472b6", // Pink
    "#f59e0b", // Amber
    "#a3e635", // Lime
    "#22d3ee", // Bright Cyan
    "#fb7185", // Rose
    "#818cf8", // Indigo
    "#fb923c", // Orange
    "#2dd4bf", // Teal
    "#e879f9", // Fuchsia
];

pub fn mcp_assign_agent_color(agent_id: &str, agent_name: Option<&str>, explicit_color: Option<&str>) -> String {
    if let Some(c) = explicit_color.map(str::trim).filter(|s| !s.is_empty()) {
        return c.to_string();
    }
    let key = agent_id.trim();
    let key_lower = key.to_lowercase();
    let name_lower = agent_name.unwrap_or("").trim().to_lowercase();
    let seed = if !key.is_empty() {
        format!("{}:{}", key_lower, name_lower)
    } else {
        name_lower
    };
    if seed.is_empty() || seed == "primary-agent:" {
        return MCP_AGENT_PALETTE[0].to_string();
    }
    let mut hash: u64 = 14695981039346656037;
    for b in seed.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(1099511628211);
    }
    let idx = (hash as usize) % MCP_AGENT_PALETTE.len();
    MCP_AGENT_PALETTE[idx].to_string()
}

#[derive(Clone, Debug)]
pub struct McpAgentSession {
    pub agent_id: String,
    pub agent_name: String,
    pub color: String,
    pub explicit_identity: bool,
}

static MCP_SESSION: std::sync::OnceLock<parking_lot::Mutex<McpAgentSession>> = std::sync::OnceLock::new();

fn default_mcp_session() -> McpAgentSession {
    let pid = std::process::id();
    let env_id = std::env::var("AETHER_AGENT_ID").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let env_name = std::env::var("AETHER_AGENT_NAME").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let env_color = std::env::var("AETHER_AGENT_COLOR").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let explicit = env_id.is_some() || env_name.is_some();
    let agent_id = env_id.unwrap_or_else(|| format!("mcp-agent-{}", pid % 10000));
    let agent_name = env_name.unwrap_or_else(|| format!("IA MCP #{}", pid % 1000));
    let color = mcp_assign_agent_color(&agent_id, Some(&agent_name), env_color.as_deref());
    McpAgentSession {
        agent_id,
        agent_name,
        color,
        explicit_identity: explicit,
    }
}

fn get_mcp_session() -> &'static parking_lot::Mutex<McpAgentSession> {
    MCP_SESSION.get_or_init(|| parking_lot::Mutex::new(default_mcp_session()))
}

#[allow(dead_code)]
pub fn init_mcp_session_identity(agent_id: Option<&str>, agent_name: Option<&str>, color: Option<&str>) {
    let mut session = get_mcp_session().lock();
    if let Some(id) = agent_id.map(str::trim).filter(|s| !s.is_empty()) {
        session.agent_id = id.to_string();
        session.explicit_identity = true;
    }
    if let Some(name) = agent_name.map(str::trim).filter(|s| !s.is_empty()) {
        session.agent_name = name.to_string();
        session.explicit_identity = true;
    }
    let resolved_color = mcp_assign_agent_color(&session.agent_id, Some(&session.agent_name), color);
    session.color = resolved_color;
}

pub fn register_mcp_client_info(client_name: &str) {
    let clean_name = client_name.trim();
    if clean_name.is_empty() {
        return;
    }
    let mut session = get_mcp_session().lock();
    if !session.explicit_identity {
        let pid = std::process::id() % 10000;
        let slug: String = clean_name
            .chars()
            .map(|c| if c.is_alphanumeric() { c.to_ascii_lowercase() } else { '-' })
            .collect();
        let slug_trimmed = slug.trim_matches('-');
        let base = if slug_trimmed.is_empty() { "mcp-ai" } else { slug_trimmed };
        session.agent_id = format!("{}-{}", base, pid);
        session.agent_name = format!("{} (#{})", clean_name, pid % 1000);
        session.color = mcp_assign_agent_color(&session.agent_id, Some(&session.agent_name), None);
    }
}

pub fn resolve_mcp_agent_identity(arguments: &Value) -> (String, String, String) {
    let arg_id = opt_str_arg(arguments, "agent_id")
        .or_else(|| opt_str_arg(arguments, "agent"))
        .or_else(|| opt_str_arg(arguments, "caller"))
        .or_else(|| opt_str_arg(arguments, "author"))
        .or_else(|| opt_str_arg(arguments, "sender"))
        .or_else(|| opt_str_arg(arguments, "role"));

    let arg_name = opt_str_arg(arguments, "agent_name")
        .or_else(|| opt_str_arg(arguments, "name"))
        .or(arg_id);

    let arg_color = opt_str_arg(arguments, "color");

    if arg_id.is_some() || arg_name.is_some() {
        let aid = arg_id
            .map(str::to_string)
            .or_else(|| arg_name.map(|n| n.to_lowercase().replace(' ', "-")))
            .unwrap_or_else(|| "primary-agent".to_string());
        let aname = arg_name
            .map(str::to_string)
            .unwrap_or_else(|| aid.clone());
        let color = mcp_assign_agent_color(&aid, Some(&aname), arg_color);
        return (aid, aname, color);
    }

    let session = get_mcp_session().lock();
    (
        session.agent_id.clone(),
        session.agent_name.clone(),
        session.color.clone(),
    )
}

fn opt_str_arg<'a>(arguments: &'a Value, key: &str) -> Option<&'a str> {
    arguments
        .get(key)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn build_telemetry_payload(target: &str, action: &str, details: &str, arguments: &Value) -> Value {
    let (agent_id, agent_name, color) = resolve_mcp_agent_identity(arguments);
    let now_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    json!({
        "target": target,
        "action": action,
        "details": details,
        "timestamp": now_ts,
        "agent_id": agent_id,
        "agent_name": agent_name,
        "color": color
    })
}

fn persist_offline_telemetry_cache(project_root: &Path, payload: &Value) {
    let aether_dir = project_root.join(".aether");
    let _ = std::fs::create_dir_all(&aether_dir);
    let cache_path = aether_dir.join("ai_telemetry_cache.json");
    let mut cache_val = std::fs::read_to_string(&cache_path)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .unwrap_or_else(|| json!({ "telemetry": null, "agents": [], "history": [] }));

    let agent_id = payload.get("agent_id").and_then(|v| v.as_str()).unwrap_or("primary-agent");
    let target = payload.get("target").and_then(|v| v.as_str()).unwrap_or("");
    let action = payload.get("action").and_then(|v| v.as_str()).unwrap_or("");

    if let Some(obj) = cache_val.as_object_mut() {
        obj.insert("telemetry".to_string(), payload.clone());

        let mut agents = obj
            .get("agents")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        if let Some(pos) = agents.iter().position(|a| a.get("agent_id").and_then(|v| v.as_str()) == Some(agent_id)) {
            agents[pos] = payload.clone();
        } else {
            agents.insert(0, payload.clone());
        }
        obj.insert("agents".to_string(), json!(agents));

        let mut history = obj
            .get("history")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let is_dup = history.first().map(|last| {
            last.get("agent_id").and_then(|v| v.as_str()) == Some(agent_id)
                && last.get("target").and_then(|v| v.as_str()) == Some(target)
                && last.get("action").and_then(|v| v.as_str()) == Some(action)
        }).unwrap_or(false);
        if !is_dup {
            history.insert(0, payload.clone());
            if history.len() > 250 {
                history.truncate(250);
            }
        }
        obj.insert("history".to_string(), json!(history));
    }

    if let Ok(s) = serde_json::to_string_pretty(&cache_val) {
        let _ = std::fs::write(&cache_path, s);
    }
}

async fn emit_mcp_telemetry(
    server_port: u16,
    project_path: &str,
    target: &str,
    action: &str,
    details: &str,
    arguments: &Value,
) -> Result<Value, String> {
    let payload = build_telemetry_payload(target, action, details, arguments);
    let p_root = resolve_project_root(project_path);
    persist_offline_telemetry_cache(&p_root, &payload);
    send_http_request(server_port, "POST", "/api/ai/telemetry", Some(&payload)).await
}

async fn fetch_active_swarm_agents(server_port: u16) -> Vec<Value> {
    match send_http_request(server_port, "GET", "/api/ai/telemetry", None).await {
        Ok(val) => val
            .get("agents")
            .and_then(|a| a.as_array())
            .cloned()
            .unwrap_or_default(),
        Err(_) => vec![],
    }
}

fn format_swarm_roster(agents: &[Value], self_id: Option<&str>) -> String {
    if agents.is_empty() {
        return "Essaim Multi-Agents : aucun autre agent actif enregistré.".to_string();
    }
    let lines: Vec<String> = agents
        .iter()
        .map(|a| {
            let aid = a.get("agent_id").and_then(|v| v.as_str()).unwrap_or("-");
            let name = a.get("agent_name").and_then(|v| v.as_str()).unwrap_or(aid);
            let color = a.get("color").and_then(|v| v.as_str()).unwrap_or("#38bdf8");
            let target = a.get("target").and_then(|v| v.as_str()).unwrap_or("-");
            let action = a.get("action").and_then(|v| v.as_str()).unwrap_or("-");
            let details = a.get("details").and_then(|v| v.as_str()).unwrap_or("");
            let tag = if self_id == Some(aid) { " (vous)" } else { "" };
            format!(
                "• **{}** [`{}` • `{}`]{} ➔ `{}` [{}] — {}",
                name, aid, color, tag, target, action, details
            )
        })
        .collect();
    format!("🌐 Essaim Multi-Agents actifs ({}):\n{}", agents.len(), lines.join("\n"))
}

static MCP_ACTIVE_PROJECT: std::sync::OnceLock<parking_lot::Mutex<Option<String>>> =
    std::sync::OnceLock::new();

pub(crate) fn set_mcp_active_project(path: &str) {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return;
    }
    let store = MCP_ACTIVE_PROJECT.get_or_init(|| parking_lot::Mutex::new(None));
    *store.lock() = Some(trimmed.to_string());
}

pub(crate) fn get_mcp_active_project() -> Option<String> {
    MCP_ACTIVE_PROJECT
        .get()
        .and_then(|m| m.lock().clone())
}

fn canonical_compare_key(p: &Path) -> String {
    let raw = p.to_string_lossy().to_string();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    let norm = stripped.replace('\\', "/");
    let trimmed = norm.trim_end_matches('/');
    #[cfg(windows)]
    {
        trimmed.to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        trimmed.to_string()
    }
}

fn paths_match(a: &Path, b: &Path) -> bool {
    canonical_compare_key(a) == canonical_compare_key(b)
}

pub(crate) async fn resolve_effective_project_root(
    server_port: u16,
    req_path_opt: Option<&str>,
    default_path: &str,
) -> PathBuf {
    if let Some(explicit) = req_path_opt.map(str::trim).filter(|s| !s.is_empty() && *s != ".") {
        return resolve_project_root(explicit);
    }
    if server_port > 0 {
        if let Ok(ws_val) = send_http_request(server_port, "GET", "/api/workspace", None).await {
            if let Some(ws_str) = ws_val
                .get("workspace")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return resolve_project_root(ws_str);
            }
        }
    }
    if let Some(active) = get_mcp_active_project() {
        return resolve_project_root(&active);
    }
    resolve_project_root(default_path)
}

fn is_same_project_path(
    raw_target_path: &str,
    requested_path: &Path,
    server_project_path: Option<&str>,
    default_path: &str,
) -> bool {
    let clean_raw = raw_target_path.trim();
    if clean_raw.is_empty() || clean_raw == "." {
        return true;
    }
    if let Some(srv_p) = server_project_path.map(str::trim).filter(|s| !s.is_empty()) {
        return paths_match(&resolve_project_root(srv_p), requested_path);
    }
    paths_match(&resolve_project_root(default_path), requested_path)
}

fn scan_project_graph_offline(p_buf: &Path) -> core_graph::graph::AetherGraph {
    let is_vault_project = obsidian_vault::detect_project_type(p_buf)
        .map(|rep| rep.project_type.is_vault() || rep.project_type.is_mixed())
        .unwrap_or(false);
    if is_vault_project {
        obsidian_vault::scan_obsidian_vault(p_buf)
            .unwrap_or_else(|_| ast_scanner::ProjectScanner::default().scan_project(p_buf))
    } else {
        ast_scanner::ProjectScanner::default().scan_project(p_buf)
    }
}

async fn fetch_mcp_graph_value(server_port: u16) -> Result<Value, String> {
    let val = send_http_request(server_port, "GET", "/api/graph?mcp=1", None).await?;
    if val.get("edges_compact").is_some() {
        return send_http_request(server_port, "GET", "/api/graph?full=1", None).await;
    }
    Ok(val)
}

async fn fetch_or_scan_project_graph(
    server_port: u16,
    target_path: &str,
    default_path: &str,
) -> core_graph::graph::AetherGraph {
    let p_buf = resolve_project_root(target_path);
    if server_port > 0 {
        if let Ok(val) = fetch_mcp_graph_value(server_port).await {
            let srv_path = val.get("project_path").and_then(|v| v.as_str());
            if is_same_project_path(target_path, &p_buf, srv_path, default_path) {
                if let Ok(g) = serde_json::from_value::<core_graph::graph::AetherGraph>(val) {
                    return g;
                }
            }
        }
    }
    scan_project_graph_offline(&p_buf)
}

pub(crate) async fn handle_mcp_request(req: JsonRpcRequest, server_port: u16, default_path: &str) -> Option<JsonRpcResponse> {
    if let Some(res) = handle_catalog_request(&req, server_port, default_path).await {
        return res;
    }
    let id = req.id;
    match req.method.as_str() {
        "initialize" => {
            if let Some(client_name) = req
                .params
                .as_ref()
                .and_then(|p| p.get("clientInfo"))
                .and_then(|c| c.get("name"))
                .and_then(|n| n.as_str())
            {
                register_mcp_client_info(client_name);
            }
            let (agent_id, agent_name, color) = resolve_mcp_agent_identity(&json!({}));
            let _ = emit_mcp_telemetry(
                server_port,
                default_path,
                "Cockpit",
                "Connexion MCP",
                &format!("Agent {} ({}) connecté au modèle", agent_name, color),
                &json!({ "agent_id": agent_id, "agent_name": agent_name, "color": color }),
            )
            .await;

            Some(JsonRpcResponse {
                jsonrpc: "2.0".to_string(),
                id,
                result: Some(json!({
                    "protocolVersion": "2024-11-05",
                    "capabilities": {
                        "tools": { "listChanged": false },
                        "resources": { "subscribe": true, "listChanged": false },
                        "prompts": { "listChanged": false },
                        "logging": {}
                    },
                    "serverInfo": {
                        "name": "aetherscope-mcp",
                        "version": env!("CARGO_PKG_VERSION"),
                        "agentIdentity": {
                            "agent_id": agent_id,
                            "agent_name": agent_name,
                            "color": color
                        }
                    },
                    "instructions": "# Directives du Serveur AetherScope V2.7 (MCP — 12 Commandes Combinées + Dialogue SAST ↔ IA)\n\
1. `aetherscope_get_graph_summary` (4-en-1) : Résumé global du graphe 3D, violations SAST/CWE, tâches actives et rescan optionnel (lecture seule, ne bascule jamais le dossier actif).\n\
2. `aetherscope_get_active_target` (3-en-1) : Téléportation caméra 3D, contrat EARS + Handshake XML et traçage des flux amont/aval.\n\
3. `aetherscope_search_symbols` (2-en-1) : Recherche multi-critères dans l'AST/Obsidian et audit filtré des violations CWE avec extraits ±2 lignes, taint et structuredContent JSON.\n\
4. `aetherscope_switch_view_mode` : Permutation entre les modes 3D 'code' (AST) et 'vault' (Obsidian).\n\
5. `aetherscope_manage_tasks` (4-en-1) : Cycle de vie des tâches (.aether/tasks/) via 'list', 'create', 'update', 'delete'.\n\
6. `aetherscope_verify_patch` (4-en-1 + Dry-Run) : Pare-Feu IA Temps Réel (< 50 ms) avec extraits ±3 lignes, support `draft_contents` en mémoire avant écriture disque et `structuredContent` JSON.\n\
7. `aetherscope_chat` (3-en-1) : Canal multi-agents du cockpit ('send', 'history', 'swarm').\n\
8. `aetherscope_manage_plugins` (6-en-1) : Gestion des plugins YAML DSL v2 & Taint SSA ('list', 'test', 'scan', 'upsert', 'toggle', 'init_bundle').\n\
9. `aetherscope_teleport_camera` : Déplacement rapide de la caméra 3D WebGL.\n\
10. `aetherscope_scan_project` : Réanalyse complète AST/SAST du projet actif.\n\
11. `aetherscope_load_project` : Charge et ouvre un nouveau dossier projet dans le Cockpit 3D WebGL 2 et bascule le FileWatcher en direct.\n\
12. `aetherscope_triage_finding` (4-en-1) : Explication CWE contextualisée par stack + découverte des sanitizers du repo (`explain`) et triage tracé des faux positifs (`false_positive`, `confirm`, `wont_fix`, `list`).\n\
• Ressources temps réel abonnables (`resources/subscribe`) : `aether://chat/inbox` et `aether://sast/diff`."
                })),
                error: None,
            })
        }
        "notifications/initialized" => None,
        "resources/subscribe" => {
            let uri = req
                .params
                .as_ref()
                .and_then(|p| p.get("uri"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if uri.is_empty() {
                Some(JsonRpcResponse {
                    jsonrpc: "2.0".to_string(),
                    id,
                    result: None,
                    error: Some(json!({ "code": -32602, "message": "Missing resource uri" })),
                })
            } else {
                subscribed_resources().lock().insert(uri.to_string());
                Some(JsonRpcResponse {
                    jsonrpc: "2.0".to_string(),
                    id,
                    result: Some(json!({ "subscribed": uri })),
                    error: None,
                })
            }
        }
        "resources/unsubscribe" => {
            let uri = req
                .params
                .as_ref()
                .and_then(|p| p.get("uri"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if !uri.is_empty() {
                subscribed_resources().lock().remove(uri);
            }
            Some(JsonRpcResponse {
                jsonrpc: "2.0".to_string(),
                id,
                result: Some(json!({ "unsubscribed": uri })),
                error: None,
            })
        }
        "ping" => Some(JsonRpcResponse {
            jsonrpc: "2.0".to_string(),
            id,
            result: Some(json!({})),
            error: None,
        }),
        "tools/call" => {
            let params = req.params.unwrap_or(json!({}));
            let raw_tool_name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let arguments = params.get("arguments").cloned().unwrap_or(json!({}));

            // Normalisation des commandes combinées (et alias rétrocompatibles)
            let tool_name = match raw_tool_name {
                "aetherscope_manage_tasks" => {
                    match arguments.get("action").and_then(|v| v.as_str()).unwrap_or("list") {
                        "create" => "aetherscope_create_task",
                        "update" => "aetherscope_update_task",
                        "delete" => "aetherscope_delete_task",
                        _ => "aetherscope_list_tasks",
                    }
                }
                "aetherscope_chat" => {
                    let act = arguments.get("action").and_then(|v| v.as_str()).unwrap_or_else(|| {
                        if arguments.get("text").and_then(|v| v.as_str()).map(|s| !s.trim().is_empty()).unwrap_or(false) {
                            "send"
                        } else {
                            "history"
                        }
                    });
                    match act {
                        "history" => "aetherscope_get_chat_history",
                        "swarm" => "aetherscope_get_swarm_state",
                        _ => "aetherscope_send_chat_message",
                    }
                }
                "aetherscope_manage_plugins" => {
                    match arguments.get("action").and_then(|v| v.as_str()).unwrap_or("list") {
                        "test" => "aetherscope_test_plugins",
                        "scan" => "aetherscope_scan_with_plugins",
                        "upsert" => "aetherscope_upsert_plugin_rule",
                        "toggle" => "aetherscope_toggle_plugin",
                        "init_bundle" => "aetherscope_init_plugin_bundle",
                        "list_visuals" => "aetherscope_list_visual_plugins",
                        "activate_visual" => "aetherscope_activate_visual_plugin",
                        "upsert_visual" => "aetherscope_upsert_visual_plugin",
                        _ => "aetherscope_list_plugins",
                    }
                }
                "aetherscope_open_folder" | "aetherscope_switch_project" => "aetherscope_load_project",
                "aetherscope_explain_cwe" => "aetherscope_triage_finding",
                other => other,
            };

            let mut structured_content: Option<Value> = None;
            let (result_content, is_error) = match tool_name {
                "aetherscope_teleport_camera" => {
                    let target = arguments.get("target").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let action = arguments.get("action").and_then(|v| v.as_str()).unwrap_or("Inspection").to_string();
                    let details = arguments.get("details").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let (self_id, self_name, self_color) = resolve_mcp_agent_identity(&arguments);
                    let (res, peers) = tokio::join!(
                        emit_mcp_telemetry(server_port, default_path, &target, &action, &details, &arguments),
                        fetch_active_swarm_agents(server_port)
                    );
                    let peer_note = if peers.len() > 1 {
                        format!("\n\n{}", format_swarm_roster(&peers, Some(&self_id)))
                    } else {
                        String::new()
                    };

                    match res {
                        Ok(_) => (json!([{
                            "type": "text",
                            "text": format!(
                                "🔭 Caméra AetherScope alignée sur : `{}` ({}) — Agent `{}` [{}]\n📡 Faisceau quantique et fil d'Ariane stellaire illuminés sur le graphe 3D WebGL 2.{}",
                                target, action, self_name, self_color, peer_note
                            )
                        }]), false),
                        Err(e) => (json!([{
                            "type": "text",
                            "text": format!("⚠️ Télémétrie enregistrée en cache (.aether/ai_telemetry_cache.json) : [{}] sur `{}` par `{}` [{}]\n(Détails : {}){}", action, target, self_name, self_color, e, peer_note)
                        }]), false),
                    }
                }

                "aetherscope_get_graph_summary" => {
                    let req_path_opt = arguments.get("path").and_then(|v| v.as_str()).map(|s| s.trim()).filter(|s| !s.is_empty());
                    let rescan = arguments.get("rescan").and_then(|v| v.as_bool()).unwrap_or(false);
                    let include_tasks = arguments.get("include_tasks").and_then(|v| v.as_bool()).unwrap_or(true);
                    let severity_filter = arguments.get("severity").and_then(|v| v.as_str());

                    let wants_active_server = req_path_opt.is_none() || req_path_opt == Some(".");
                    let mut switched_warning: Option<String> = None;

                    // Lecture seule : ne jamais basculer silencieusement le dossier actif du Cockpit !
                    let (graph_val_res, p_buf) = if server_port > 0 {
                        if wants_active_server {
                            let res = if rescan {
                                // Passer "." force le serveur à réanalyser SON projet actif (jamais le default_path figé du CLI MCP)
                                match send_http_request(server_port, "POST", "/api/analyze", Some(&json!({ "path": "." }))).await {
                                    Ok(val) => Ok(val),
                                    Err(_) => fetch_mcp_graph_value(server_port).await,
                                }
                            } else {
                                fetch_mcp_graph_value(server_port).await
                            };
                            let resolved = match res.as_ref().ok().and_then(|v| v.get("project_path").and_then(|p| p.as_str())) {
                                Some(srv_p) if !srv_p.trim().is_empty() => resolve_project_root(srv_p),
                                _ => resolve_effective_project_root(server_port, None, default_path).await,
                            };
                            (res, resolved)
                        } else {
                            let explicit = req_path_opt.unwrap_or(default_path);
                            let req_buf = resolve_project_root(explicit);
                            match fetch_mcp_graph_value(server_port).await {
                                Ok(val) => {
                                    let srv_path = val.get("project_path").and_then(|v| v.as_str());
                                    if is_same_project_path(explicit, &req_buf, srv_path, default_path) {
                                        if rescan {
                                            let r = send_http_request(server_port, "POST", "/api/analyze", Some(&json!({ "path": "." }))).await;
                                            (r.or(Ok(val)), req_buf)
                                        } else {
                                            (Ok(val), req_buf)
                                        }
                                    } else {
                                        // Chemin différent du dossier ouvert dans le Cockpit : scan lecture seule hors-cockpit !
                                        let active_label = srv_path.unwrap_or("projet actif");
                                        switched_warning = Some(format!(
                                            "\n\n💡 **Note :** Le Cockpit 3D reste sur `{}`. Pour ouvrir `{}` dans AetherScope, utilisez `aetherscope_load_project({{\"path\": \"{}\"}})`.",
                                            active_label,
                                            req_buf.display(),
                                            req_buf.to_string_lossy().replace('\\', "/")
                                        ));
                                        (Err("different_project_readonly".to_string()), req_buf)
                                    }
                                }
                                Err(e) => (Err(e), req_buf),
                            }
                        }
                    } else {
                        let resolved = resolve_project_root(req_path_opt.unwrap_or(default_path));
                        (Err("offline".to_string()), resolved)
                    };

                    let target_path_str = p_buf.to_string_lossy().to_string();

                    let proj_label = p_buf
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| "Projet".to_string());

                    let status_opt = if graph_val_res.is_ok() {
                        let (_, st_res) = tokio::join!(
                            emit_mcp_telemetry(
                                server_port,
                                &target_path_str,
                                &proj_label,
                                "Cartographie AST",
                                "Analyse globale de l'architecture et des tâches du projet",
                                &arguments,
                            ),
                            send_http_request(server_port, "GET", "/api/project/status", None)
                        );
                        st_res.ok()
                    } else {
                        let payload = build_telemetry_payload(
                            &proj_label,
                            "Cartographie AST",
                            "Analyse globale de l'architecture et des tâches du projet",
                            &arguments,
                        );
                        persist_offline_telemetry_cache(&p_buf, &payload);
                        None
                    };

                    let (mut summary, resolved_graph_opt) = match graph_val_res {
                        Ok(graph_val) => {
                            let s = format_graph_summary(&graph_val, status_opt.as_ref());
                            let g_opt = if severity_filter.is_some() {
                                serde_json::from_value::<core_graph::graph::AetherGraph>(graph_val).ok()
                            } else {
                                None
                            };
                            (s, g_opt)
                        }
                        Err(_) => {
                            // Offline / read-only fallback: detect project type and scan once
                            let report_res = obsidian_vault::detect_project_type(&p_buf);
                            let g = match report_res {
                                Ok(ref rep) if rep.project_type.is_vault() || rep.project_type.is_mixed() => {
                                    obsidian_vault::scan_obsidian_vault(&p_buf)
                                        .unwrap_or_else(|_| ast_scanner::ProjectScanner::default().scan_project(&p_buf))
                                }
                                _ => ast_scanner::ProjectScanner::default().scan_project(&p_buf),
                            };
                            let status_json = report_res.ok().map(|r| serde_json::to_value(&r).unwrap_or_default());
                            let g_val = serde_json::to_value(&g).unwrap_or_default();
                            let s = format_graph_summary(&g_val, status_json.as_ref());
                            (s, Some(g))
                        }
                    };

                    if let Some(note) = switched_warning {
                        summary.push_str(&note);
                    }

                    if let Some(sev) = severity_filter {
                        let g = resolved_graph_opt.unwrap_or_else(|| ast_scanner::ProjectScanner::default().scan_project(&p_buf));
                        summary.push_str("\n\n---\n");
                        summary.push_str(&format_violations_response(&g, Some(sev), None, None));
                    }

                    if include_tasks {
                        let active_tasks: Vec<_> = ai_file_bridge::TaskManager::list_tasks(&p_buf)
                            .into_iter()
                            .filter(|t| t.status != ai_file_bridge::TaskStatus::Done && t.status != ai_file_bridge::TaskStatus::Cancelled)
                            .collect();
                        summary.push_str(&format!("\n\n📋 **Tâches Actives ({} en cours) :**\n", active_tasks.len()));
                        if active_tasks.is_empty() {
                            summary.push_str("  - Aucune tâche active. Utilisez `aetherscope_manage_tasks({\"action\": \"create\", ...})` pour structurer votre mission.\n");
                        } else {
                            for t in active_tasks.iter().take(10) {
                                summary.push_str(&format!(
                                    "  - `{}` [{:?}] **{}** ({:?}, {}%) — Cible: `{}`\n",
                                    t.id,
                                    t.kind,
                                    t.title,
                                    t.status,
                                    t.progress,
                                    t.target_symbol.as_deref().unwrap_or("-")
                                ));
                            }
                        }
                    }

                    let inbox_path = p_buf.join(".aether").join("CHAT_INBOX.md");
                    if let Ok(content) = std::fs::read_to_string(&inbox_path) {
                        if content.contains("PENDING_AI_RESPONSE") {
                            summary.push_str("\n\n---\n💬 **[MESSAGE UTILISATEUR EN ATTENTE DANS LE COCKPIT]**\nUn message a été envoyé depuis le chat Cockpit d'AetherScope.\nConsultez-le avec `aetherscope_chat({\"action\": \"history\"})` ou lisez `.aether/CHAT_INBOX.md` et répondez avec `aetherscope_chat({\"action\": \"send\", \"text\": \"...\"})`.\n");
                        }
                    }

                    (json!([{ "type": "text", "text": summary }]), false)
                }

                "aetherscope_switch_view_mode" => {
                    let mode = arguments
                        .get("mode")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .trim()
                        .to_lowercase();

                    if mode != "code" && mode != "vault" {
                        (
                            json!([{
                                "type": "text",
                                "text": "⚠️ Erreur: Le paramètre 'mode' est requis et doit être soit 'code' soit 'vault'."
                            }]),
                            true,
                        )
                    } else {
                        let target_path = arguments.get("path").and_then(|v| v.as_str()).unwrap_or(default_path);

                        // 1. Send spatial telemetry to update Cockpit HUD
                        let _ = emit_mcp_telemetry(
                            server_port,
                            target_path,
                            &format!("Vision: {}", mode),
                            "Bascule Vision Cockpit",
                            &format!("Bascule du cockpit vers la vision '{}'", mode),
                            &arguments,
                        )
                        .await;

                        // 2. Call POST /api/view_mode on Axum backend
                        let res = send_http_request(
                            server_port,
                            "POST",
                            "/api/view_mode",
                            Some(&json!({ "mode": mode })),
                        )
                        .await;

                        match res {
                            Ok(graph_val) => {
                                if graph_val.get("status").and_then(|s| s.as_str()) == Some("error") {
                                    let err_msg = graph_val
                                        .get("message")
                                        .and_then(|m| m.as_str())
                                        .unwrap_or("Erreur lors du basculement de vision");
                                    let text = format!("⚠️ Échec du basculement en mode vision `{}` : {}", mode, err_msg);
                                    (json!([{ "type": "text", "text": text }]), true)
                                } else {
                                    let nodes_cnt = graph_val.get("nodes").and_then(|n| n.as_array()).map(|a| a.len()).unwrap_or(0);
                                    let edges_cnt = graph_val.get("edges").and_then(|e| e.as_array()).map(|a| a.len()).unwrap_or(0);
                                    let text = format!(
                                        "🌌 Cockpit AetherScope basculé avec succès en mode vision : `{}`\n\
                                         • Graphe actif synchronisé : {} nœuds, {} relations\n\
                                         • Visualiseur WebGL 2 actualisé en direct sur http://127.0.0.1:{}",
                                        mode, nodes_cnt, edges_cnt, server_port
                                    );
                                    (json!([{ "type": "text", "text": text }]), false)
                                }
                            }
                            Err(e) => {
                                if e.starts_with("HTTP error") {
                                    let text = format!("⚠️ Échec du basculement en mode vision `{}` : {}", mode, e);
                                    (json!([{ "type": "text", "text": text }]), true)
                                } else {
                                    // Offline fallback
                                    let p_buf = resolve_project_root(target_path);
                                    let report = obsidian_vault::detect_project_type(&p_buf).ok();
                                    let is_avail = report.as_ref().map(|r| r.is_vault_mode_available()).unwrap_or(false);
                                    let text = format!(
                                        "🌌 Mode vision sélectionné : `{}` (Mode hors-ligne / Autonome)\n\
                                         • Projet : `{}`\n\
                                         • Disponibilité vision vault : {}\n\
                                         💡 Lancez `aether-engine` pour visualiser le basculement dynamique dans le cockpit WebGL 2.",
                                        mode,
                                        p_buf.display(),
                                        if is_avail { "Oui (Vault/Mixed)" } else { "Non disponible (PureCode)" }
                                    );
                                    (json!([{ "type": "text", "text": text }]), false)
                                }
                            }
                        }
                    }
                }

                "aetherscope_send_chat_message" => {
                    let text = arguments.get("text").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let thought = arguments.get("thought").and_then(|v| v.as_str()).unwrap_or("");
                    let target = arguments.get("target_symbol").and_then(|v| v.as_str()).map(|s| s.to_string());

                    if text.trim().is_empty() {
                        (json!([{ "type": "text", "text": "⚠️ Erreur: Le paramètre 'text' ne peut pas être vide." }]), true)
                    } else {
                        let (agent_id, agent_name, color) = resolve_mcp_agent_identity(&arguments);
                        if let Some(ref sym) = target {
                            if !sym.trim().is_empty() {
                                let _ = emit_mcp_telemetry(server_port, default_path, sym, "Debrief Chat IA", &text, &arguments).await;
                            }
                        }

                        let full_payload = if !thought.is_empty() {
                            format!("<thought>\n{}\n</thought>\n{}", thought, text)
                        } else {
                            text
                        };

                        let recipient = opt_str_arg(&arguments, "recipient");
                        let sender_label = agent_name.as_str();

                        let mut chat_body = json!({
                            "text": full_payload,
                            "sender": sender_label,
                            "target_symbol": target,
                            "agent_id": agent_id,
                            "agent_name": agent_name,
                            "color": color
                        });
                        if let Some(obj) = chat_body.as_object_mut() {
                            if let Some(v) = recipient { obj.insert("recipient".to_string(), json!(v)); }
                        }

                        let res = send_http_request(server_port, "POST", "/api/ai/chat", Some(&chat_body)).await;

                        match res {
                            Ok(_) => (json!([{ "type": "text", "text": format!("💬 Message posté par {} [{}] dans le canal multi-agents AetherScope.", sender_label, color) }]), false),
                            Err(e) => (json!([{ "type": "text", "text": format!("⚠️ Erreur envoi chat AetherScope : {}", e) }]), true),
                        }
                    }
                }

                "aetherscope_get_chat_history" => {
                    let recipient_filter = opt_str_arg(&arguments, "recipient").map(|s| s.to_lowercase());
                    let res = send_http_request(server_port, "GET", "/api/ai/chat", None).await;
                    match res {
                        Ok(mut val) => {
                            if let Some(ref filter) = recipient_filter {
                                if filter != "all" {
                                    if let Some(msgs) = val.get("messages").and_then(|m| m.as_array()).cloned() {
                                        let mention = format!("@{}", filter);
                                        let filtered: Vec<Value> = msgs
                                            .into_iter()
                                            .filter(|m| {
                                                let rec = m.get("recipient").and_then(|r| r.as_str()).unwrap_or("").to_lowercase();
                                                let txt = m.get("text").and_then(|t| t.as_str()).unwrap_or("").to_lowercase();
                                                rec == *filter || rec == "all" || txt.contains(&mention)
                                            })
                                            .collect();
                                        if let Some(obj) = val.as_object_mut() {
                                            obj.insert("messages".to_string(), json!(filtered));
                                        }
                                    }
                                }
                            }
                            (json!([{ "type": "text", "text": serde_json::to_string_pretty(&val).unwrap_or_default() }]), false)
                        }
                        Err(e) => (json!([{ "type": "text", "text": format!("⚠️ Erreur historique chat : {}", e) }]), true),
                    }
                }

                "aetherscope_get_swarm_state" => {
                    let self_id = opt_str_arg(&arguments, "agent_id").or_else(|| opt_str_arg(&arguments, "agent_name"));
                    let peers = fetch_active_swarm_agents(server_port).await;
                    let roster = format_swarm_roster(&peers, self_id);
                    let chat_res = send_http_request(server_port, "GET", "/api/ai/chat", None).await.ok();
                    let recent_count = chat_res
                        .as_ref()
                        .and_then(|v| v.get("messages").and_then(|m| m.as_array()))
                        .map(|a| a.len())
                        .unwrap_or(0);
                    let summary = json!({
                        "roster_markdown": roster,
                        "agents_count": peers.len(),
                        "agents": peers,
                        "chat_messages_count": recent_count,
                        "resource_uri": "aether://agents/swarm"
                    });
                    (json!([{ "type": "text", "text": serde_json::to_string_pretty(&summary).unwrap_or_default() }]), false)
                }

                "aetherscope_get_active_target" => {
                    let symbol_id = arguments.get("symbol_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let target_path = arguments.get("path").and_then(|v| v.as_str()).unwrap_or(default_path);
                    let action = arguments.get("action").and_then(|v| v.as_str()).unwrap_or("Inspection");
                    let details = arguments.get("details").and_then(|v| v.as_str()).unwrap_or("Inspection combinée Cible + Contrat EARS + Flux");
                    let trace_direction = arguments.get("trace_direction").and_then(|v| v.as_str()).unwrap_or("both");
                    let max_depth = arguments.get("max_depth").and_then(|v| v.as_u64()).unwrap_or(2) as usize;

                    if symbol_id.trim().is_empty() {
                        (json!([{ "type": "text", "text": "⚠️ Erreur: Le paramètre 'symbol_id' est requis." }]), true)
                    } else if SecretGuard::is_secret_path(&symbol_id) || SecretGuard::is_secret_path(target_path) {
                        (json!([{
                            "type": "text",
                            "text": format!("🛡️ [SÉCURITÉ V2 / SECRET GUARD] Accès interdit : Le fichier ou symbole '{}' est un fichier de secrets ou de configuration sensible (.env, clés privées, credentials). L'accès direct par l'IA est strictement bloqué pour protéger vos secrets.", symbol_id)
                        }]), true)
                    } else {
                        // 1 & 2. Téléportation caméra 3D + Récupération du contexte cible & contrat EARS en parallèle
                        let target_body = json!({ "symbol_id": symbol_id });
                        let (_, res) = tokio::join!(
                            emit_mcp_telemetry(server_port, target_path, &symbol_id, action, details, &arguments),
                            send_http_request(server_port, "POST", "/api/ai/target", Some(&target_body))
                        );

                        let (text, is_err) = match res {
                            Ok(val) if val.get("status").and_then(|v| v.as_str()) == Some("ok") => {
                                let mut t = format_active_target_response(&val);
                                if let Some(flow_text) = format_trace_flow_from_target_val(&val, &symbol_id, trace_direction) {
                                    t.push_str("\n\n---\n");
                                    t.push_str(&flow_text);
                                }
                                (t, false)
                            }
                            _ => {
                                let t = offline_active_target_fallback_with_trace(
                                    target_path,
                                    &symbol_id,
                                    trace_direction,
                                    max_depth,
                                );
                                let err = t.starts_with("⚠️") || t.contains("introuvable dans");
                                (t, err)
                            }
                        };
                        let sanitized_text = SecretMasker::mask_text(&text);
                        (json!([{ "type": "text", "text": sanitized_text }]), is_err)
                    }
                }

                "aetherscope_scan_project" => {
                    let req_path_opt = arguments
                        .get("path")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    // Si path est omis ou ".", on passe "." à /api/analyze pour réanalyser
                    // le projet ACTIF du Cockpit (sans jamais ressauter vers l'ancien default_path CLI).
                    let analyze_path_arg = match req_path_opt {
                        None | Some(".") => ".".to_string(),
                        Some(explicit) => {
                            let p = resolve_project_root(explicit);
                            if !p.exists() {
                                let err_msg = format!("⚠️ Chemin introuvable pour le scan : `{}`", explicit);
                                return Some(JsonRpcResponse {
                                    jsonrpc: "2.0".to_string(),
                                    id,
                                    result: Some(json!({
                                        "content": [{ "type": "text", "text": err_msg }],
                                        "isError": true
                                    })),
                                    error: None,
                                });
                            }
                            p.to_string_lossy().to_string()
                        }
                    };

                    let res = if server_port > 0 {
                        send_http_request(server_port, "POST", "/api/analyze", Some(&json!({
                            "path": analyze_path_arg
                        }))).await
                    } else {
                        Err("offline".to_string())
                    };

                    match res {
                        Ok(val) => {
                            let active_label = val
                                .get("project_path")
                                .and_then(|v| v.as_str())
                                .filter(|s| !s.trim().is_empty())
                                .unwrap_or(&analyze_path_arg)
                                .to_string();
                            if analyze_path_arg != "." {
                                set_mcp_active_project(&active_label);
                            }
                            let _ = emit_mcp_telemetry(
                                server_port,
                                &active_label,
                                &active_label,
                                "Scan de Projet AST",
                                "Réanalyse complète déclenchée par l'agent IA via MCP",
                                &arguments,
                            ).await;

                            let status_opt = send_http_request(server_port, "GET", "/api/project/status", None).await.ok();
                            let summary = format_graph_summary(&val, status_opt.as_ref());
                            (json!([{
                                "type": "text",
                                "text": format!("⚡ Projet `{}` réanalysé et synchronisé avec succès dans AetherScope V2 !\n\n{}", active_label, summary)
                            }]), false)
                        }
                        Err(e) => {
                            let p_buf = resolve_effective_project_root(server_port, req_path_opt, default_path).await;
                            let report_res = obsidian_vault::detect_project_type(&p_buf);
                            let g = match report_res {
                                Ok(ref rep) if rep.project_type.is_vault() || rep.project_type.is_mixed() => {
                                    obsidian_vault::scan_obsidian_vault(&p_buf)
                                        .unwrap_or_else(|_| ast_scanner::ProjectScanner::default().scan_project(&p_buf))
                                }
                                _ => ast_scanner::ProjectScanner::default().scan_project(&p_buf),
                            };
                            let status_json = report_res.ok().map(|r| serde_json::to_value(&r).unwrap_or_default());
                            let g_val = serde_json::to_value(&g).unwrap_or_default();
                            let summary = format_graph_summary(&g_val, status_json.as_ref());
                            (json!([{
                                "type": "text",
                                "text": format!("⚡ Projet `{}` analysé (mode autonome AST direct - serveur: {}) :\n\n{}", p_buf.display(), e, summary)
                            }]), false)
                        }
                    }
                }

                "aetherscope_load_project" => {
                    let raw_path = arguments
                        .get("path")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .unwrap_or("");
                    let exclusions_opt: Option<Vec<String>> = arguments
                        .get("exclusions")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                                .filter(|s| !s.is_empty())
                                .collect()
                        });
                    let requested_view = arguments
                        .get("view_mode")
                        .and_then(|v| v.as_str())
                        .map(|s| s.trim().to_lowercase())
                        .filter(|s| s == "code" || s == "vault");

                    if raw_path.is_empty() {
                        (
                            json!([{
                                "type": "text",
                                "text": "⚠️ Erreur: Le paramètre 'path' est requis pour charger un dossier dans AetherScope."
                            }]),
                            true,
                        )
                    } else if SecretGuard::is_secret_path(raw_path) {
                        (
                            json!([{
                                "type": "text",
                                "text": format!("🛡️ [SÉCURITÉ V2 / SECRET GUARD] Chargement refusé : le chemin '{}' cible un emplacement sensible protégé.", raw_path)
                            }]),
                            true,
                        )
                    } else {
                        let mut p_buf = resolve_project_root(raw_path);
                        if p_buf.is_file() {
                            if let Some(parent) = p_buf.parent() {
                                p_buf = parent.to_path_buf();
                            }
                        }
                        if !p_buf.exists() || !p_buf.is_dir() {
                            (
                                json!([{
                                    "type": "text",
                                    "text": format!("⚠️ Dossier introuvable ou invalide : `{}` (résolu en `{}`).", raw_path, p_buf.display())
                                }]),
                                true,
                            )
                        } else {
                            let clean_path = p_buf.to_string_lossy().to_string();
                            let proj_label = p_buf
                                .file_name()
                                .map(|n| n.to_string_lossy().to_string())
                                .unwrap_or_else(|| clean_path.clone());

                            let mut analyze_payload = json!({ "path": clean_path });
                            if let Some(ref excl) = exclusions_opt {
                                if let Some(obj) = analyze_payload.as_object_mut() {
                                    obj.insert("exclusions".to_string(), json!(excl));
                                }
                            }

                            let res = if server_port > 0 {
                                send_http_request(server_port, "POST", "/api/analyze", Some(&analyze_payload)).await
                            } else {
                                Err("offline".to_string())
                            };

                            set_mcp_active_project(&clean_path);

                            match res {
                                Ok(mut graph_val) => {
                                    if let Some(ref vm) = requested_view {
                                        if let Ok(switched_val) = send_http_request(
                                            server_port,
                                            "POST",
                                            "/api/view_mode",
                                            Some(&json!({ "mode": vm })),
                                        ).await {
                                            if switched_val.get("status").and_then(|s| s.as_str()) != Some("error") {
                                                graph_val = switched_val;
                                            }
                                        }
                                    }

                                    let load_details = format!("Dossier `{}` chargé dans AetherScope via MCP", proj_label);
                                    let (_, status_res) = tokio::join!(
                                        emit_mcp_telemetry(
                                            server_port,
                                            &clean_path,
                                            &proj_label,
                                            "Chargement Projet",
                                            &load_details,
                                            &arguments,
                                        ),
                                        send_http_request(server_port, "GET", "/api/project/status", None)
                                    );
                                    let status_opt = status_res.ok();
                                    let summary = format_graph_summary(&graph_val, status_opt.as_ref());
                                    let active_tasks_count = ai_file_bridge::TaskManager::list_tasks(&p_buf)
                                        .into_iter()
                                        .filter(|t| t.status != ai_file_bridge::TaskStatus::Done && t.status != ai_file_bridge::TaskStatus::Cancelled)
                                        .count();

                                    (
                                        json!([{
                                            "type": "text",
                                            "text": format!(
                                                "📂 Dossier chargé dans AetherScope avec succès : `{}`\n\
                                                 • FileWatcher temps réel & Cockpit WebGL 3D synchronisés (http://127.0.0.1:{})\n\
                                                 • Tâches actives dans ce projet : {}\n\n{}",
                                                clean_path, server_port, active_tasks_count, summary
                                            )
                                        }]),
                                        false,
                                    )
                                }
                                Err(e) => {
                                    let report_res = obsidian_vault::detect_project_type(&p_buf);
                                    let g = match report_res {
                                        Ok(ref rep) if rep.project_type.is_vault() || rep.project_type.is_mixed() => {
                                            if requested_view.as_deref() == Some("code") && rep.project_type.is_mixed() {
                                                ast_scanner::ProjectScanner::default().scan_project(&p_buf)
                                            } else {
                                                obsidian_vault::scan_obsidian_vault(&p_buf)
                                                    .unwrap_or_else(|_| ast_scanner::ProjectScanner::default().scan_project(&p_buf))
                                            }
                                        }
                                        _ => ast_scanner::ProjectScanner::default().scan_project(&p_buf),
                                    };
                                    let status_json = report_res.ok().map(|r| serde_json::to_value(&r).unwrap_or_default());
                                    let g_val = serde_json::to_value(&g).unwrap_or_default();
                                    let summary = format_graph_summary(&g_val, status_json.as_ref());
                                    (
                                        json!([{
                                            "type": "text",
                                            "text": format!(
                                                "📂 Dossier `{}` défini comme projet actif MCP (mode autonome - serveur Cockpit : {})\n\n{}",
                                                clean_path, e, summary
                                            )
                                        }]),
                                        false,
                                    )
                                }
                            }
                        }
                    }
                }

                "aetherscope_create_task" => {
                    let title = arguments.get("title").and_then(|v| v.as_str()).unwrap_or("Nouvelle tâche").to_string();
                    let kind_str = arguments.get("kind").and_then(|v| v.as_str()).unwrap_or("function").to_string();
                    let target_symbol = arguments.get("target_symbol").and_then(|v| v.as_str()).map(|s| s.to_string());
                    let target_file = arguments.get("target_file").and_then(|v| v.as_str()).map(|s| s.to_string());
                    let priority = arguments.get("priority").and_then(|v| v.as_str()).map(|s| s.to_string());
                    let initial_readme = arguments.get("initial_readme").and_then(|v| v.as_str()).map(|s| s.to_string());
                    let req_path = opt_str_arg(&arguments, "path").unwrap_or(default_path);
                    let (agent_id, agent_name, color) = resolve_mcp_agent_identity(&arguments);

                    if let Some(sym) = target_symbol.as_ref().or(target_file.as_ref()) {
                        if !sym.trim().is_empty() {
                            let _ = emit_mcp_telemetry(server_port, req_path, sym, "Création Tâche", &title, &arguments).await;
                        }
                    }

                    let payload = json!({
                        "title": title,
                        "kind": kind_str,
                        "target_symbol": target_symbol,
                        "target_file": target_file,
                        "author": agent_name,
                        "agent_id": agent_id,
                        "agent_name": agent_name,
                        "color": color,
                        "priority": priority,
                        "initial_readme": initial_readme
                    });

                    let res = send_http_request(server_port, "POST", "/api/tasks", Some(&payload)).await;
                    match res {
                        Ok(val) => {
                            let task_obj = val.get("task");
                            let task_id = task_obj.and_then(|t| t.get("id")).and_then(|i| i.as_str()).unwrap_or("");
                            (json!([{
                                "type": "text",
                                "text": format!("📋 Tâche `{}` créée avec succès !\n📁 Mini-README disponible dans `.aether/tasks/{}/README.md`\n{}", task_id, task_id, serde_json::to_string_pretty(&val).unwrap_or_default())
                            }]), false)
                        }
                        Err(_) => {
                            let p_buf = resolve_project_root(req_path);
                            let kind = ai_file_bridge::TaskKind::from_str_loose(&kind_str);
                            match ai_file_bridge::TaskManager::create_task_with_agent(
                                &p_buf,
                                &title,
                                kind,
                                target_symbol.as_deref(),
                                target_file.as_deref(),
                                &agent_name,
                                priority.as_deref(),
                                initial_readme.as_deref(),
                                Some(&agent_id),
                                Some(&agent_name),
                                Some(&color),
                            ) {
                                Ok(t) => (json!([{
                                    "type": "text",
                                    "text": format!("📋 Tâche `{}` créée (mode offline) !\n📁 Fichier : `.aether/tasks/{}/README.md`", t.id, t.id)
                                }]), false),
                                Err(e) => (json!([{ "type": "text", "text": format!("⚠️ Erreur création tâche : {}", e) }]), true),
                            }
                        }
                    }
                }

                "aetherscope_update_task" => {
                    let task_id = arguments.get("task_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let title = arguments.get("title").and_then(|v| v.as_str()).map(|s| s.to_string());
                    let status_str = arguments.get("status").and_then(|v| v.as_str()).map(|s| s.to_string());
                    let progress = arguments.get("progress").and_then(|v| v.as_u64()).map(|p| p as u8);
                    let progress_note = arguments.get("progress_note").and_then(|v| v.as_str()).map(|s| s.to_string());
                    let full_readme = arguments.get("full_readme").and_then(|v| v.as_str()).map(|s| s.to_string());
                    let target_symbol = arguments.get("target_symbol").and_then(|v| v.as_str()).map(|s| s.to_string());
                    let target_file = arguments.get("target_file").and_then(|v| v.as_str()).map(|s| s.to_string());
                    let priority = arguments.get("priority").and_then(|v| v.as_str()).map(|s| s.to_string());
                    let req_path = opt_str_arg(&arguments, "path").unwrap_or(default_path);
                    let (agent_id, agent_name, color) = resolve_mcp_agent_identity(&arguments);

                    if task_id.trim().is_empty() {
                        (json!([{ "type": "text", "text": "⚠️ Erreur: 'task_id' requis pour la mise à jour." }]), true)
                    } else {
                        if let Some(sym) = target_symbol.as_ref().or(target_file.as_ref()) {
                            if !sym.trim().is_empty() {
                                let _ = emit_mcp_telemetry(
                                    server_port,
                                    req_path,
                                    sym,
                                    "Mise à jour Tâche",
                                    progress_note.as_deref().unwrap_or(&task_id),
                                    &arguments,
                                )
                                .await;
                            }
                        }

                        let payload = json!({
                            "task_id": task_id,
                            "title": title,
                            "target_symbol": target_symbol,
                            "target_file": target_file,
                            "priority": priority,
                            "status": status_str,
                            "progress": progress,
                            "progress_note": progress_note,
                            "full_readme": full_readme,
                            "agent_id": agent_id,
                            "agent_name": agent_name,
                            "color": color
                        });

                        let res = send_http_request(server_port, "POST", "/api/tasks/update", Some(&payload)).await;
                        match res {
                            Ok(val) => (json!([{
                                "type": "text",
                                "text": format!("⚡ Tâche `{}` mise à jour avec succès :\n{}", task_id, serde_json::to_string_pretty(&val).unwrap_or_default())
                            }]), false),
                            Err(_) => {
                                let p_buf = resolve_project_root(req_path);
                                let status = status_str.as_deref().map(ai_file_bridge::TaskStatus::from_str_loose);
                                match ai_file_bridge::TaskManager::update_task_with_meta(
                                    &p_buf,
                                    &task_id,
                                    status,
                                    progress,
                                    progress_note.as_deref(),
                                    full_readme.as_deref(),
                                    title.as_deref(),
                                    target_symbol.as_deref(),
                                    target_file.as_deref(),
                                    priority.as_deref(),
                                    Some(&agent_id),
                                    Some(&agent_name),
                                    Some(&color),
                                ) {
                                    Ok(Some(t)) => (json!([{
                                        "type": "text",
                                        "text": format!("⚡ Tâche `{}` mise à jour (mode offline). Statut: {:?}, Progrès: {}%", t.id, t.status, t.progress)
                                    }]), false),
                                    Ok(None) => (json!([{ "type": "text", "text": format!("⚠️ Tâche `{}` introuvable.", task_id) }]), true),
                                    Err(e) => (json!([{ "type": "text", "text": format!("⚠️ Erreur mise à jour tâche : {}", e) }]), true),
                                }
                            }
                        }
                    }
                }

                "aetherscope_delete_task" => {
                    let task_id = arguments.get("task_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let req_path = opt_str_arg(&arguments, "path").unwrap_or(default_path);
                    if task_id.trim().is_empty() {
                        (json!([{ "type": "text", "text": "⚠️ Erreur: 'task_id' requis pour la suppression." }]), true)
                    } else {
                        let res = send_http_request(server_port, "POST", "/api/tasks/delete", Some(&json!({ "task_id": task_id }))).await;
                        match res {
                            Ok(val) => {
                                let deleted = val.get("deleted").and_then(|v| v.as_bool()).unwrap_or(true);
                                if deleted {
                                    (json!([{ "type": "text", "text": format!("🗑️ Tâche `{}` supprimée avec succès.", task_id) }]), false)
                                } else {
                                    (json!([{ "type": "text", "text": format!("⚠️ Tâche `{}` introuvable.", task_id) }]), true)
                                }
                            }
                            Err(_) => {
                                let p_buf = resolve_project_root(req_path);
                                match ai_file_bridge::TaskManager::delete_task(&p_buf, &task_id) {
                                    Ok(true) => (json!([{ "type": "text", "text": format!("🗑️ Tâche `{}` supprimée (mode offline).", task_id) }]), false),
                                    Ok(false) => (json!([{ "type": "text", "text": format!("⚠️ Tâche `{}` introuvable.", task_id) }]), true),
                                    Err(e) => (json!([{ "type": "text", "text": format!("⚠️ Erreur suppression tâche : {}", e) }]), true),
                                }
                            }
                        }
                    }
                }

                "aetherscope_list_tasks" => {
                    let filter = arguments
                        .get("status_filter")
                        .or_else(|| arguments.get("status"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("active");
                    let req_path = opt_str_arg(&arguments, "path").unwrap_or(default_path);
                    let res = send_http_request(server_port, "GET", "/api/tasks", None).await;

                    let tasks = match res {
                        Ok(val) => {
                            if let Some(arr) = val.get("tasks").and_then(|t| t.as_array()) {
                                arr.clone()
                            } else {
                                vec![]
                            }
                        }
                        Err(_) => {
                            let p_buf = resolve_project_root(req_path);
                            let raw_tasks = ai_file_bridge::TaskManager::list_tasks(&p_buf);
                            serde_json::to_value(&raw_tasks).ok().and_then(|v| v.as_array().cloned()).unwrap_or_default()
                        }
                    };

                    let filtered: Vec<&Value> = tasks.iter().filter(|t| {
                        let st = t.get("status").and_then(|s| s.as_str()).unwrap_or("");
                        match filter {
                            "all" => true,
                            "done" => st == "done",
                            _ => st != "done" && st != "cancelled",
                        }
                    }).collect();

                    if filtered.is_empty() {
                        (json!([{ "type": "text", "text": "📋 Aucune tâche trouvée pour ce filtre." }]), false)
                    } else {
                        let mut output = format!("📋 Tâches AetherScope (Total : {}):\n\n", filtered.len());
                        for t in filtered {
                            let id = t.get("id").and_then(|v| v.as_str()).unwrap_or("");
                            let title = t.get("title").and_then(|v| v.as_str()).unwrap_or("");
                            let kind = t.get("kind").and_then(|v| v.as_str()).unwrap_or("");
                            let status = t.get("status").and_then(|v| v.as_str()).unwrap_or("");
                            let progress = t.get("progress").and_then(|v| v.as_u64()).unwrap_or(0);
                            let target = t.get("target_symbol").and_then(|v| v.as_str()).unwrap_or("-");
                            let summary = t.get("readme_summary").and_then(|v| v.as_str()).unwrap_or("");

                            output.push_str(&format!("• `{}` [{}] **{}** ({}, {}%)\n  - Cible : `{}`\n  - Avancement : {}\n\n", id, kind, title, status, progress, target, summary));
                        }
                        (json!([{ "type": "text", "text": output }]), false)
                    }
                }

                "aetherscope_search_symbols" => {
                    let query = arguments.get("query").and_then(|v| v.as_str()).unwrap_or("");
                    let layer = arguments.get("layer").and_then(|v| v.as_str());
                    let kind = arguments.get("kind").and_then(|v| v.as_str());
                    let stereotype = arguments.get("stereotype").and_then(|v| v.as_str());
                    let has_violation = arguments.get("has_violation").and_then(|v| v.as_bool());
                    let cwe_id = arguments.get("cwe_id").and_then(|v| v.as_str());
                    let severity = arguments.get("severity").and_then(|v| v.as_str());
                    let file_pattern = arguments.get("file_pattern").and_then(|v| v.as_str());
                    let limit = arguments.get("limit").and_then(|v| v.as_u64()).unwrap_or(15) as usize;
                    let req_path = arguments.get("path").and_then(|v| v.as_str()).unwrap_or(default_path);
                    let scope_mode = arguments.get("scope_mode").and_then(|v| v.as_str()).unwrap_or("all");

                    let p_buf = resolve_project_root(req_path);
                    let mut g = fetch_or_scan_project_graph(server_port, req_path, default_path).await;
                    g.nodes.retain(|n| !SecretGuard::is_secret_path(&n.file_path));

                    if scope_mode == "recommend_scope" {
                        let (cfg, recs) = load_or_recommend_bounty_scope(&p_buf, &g);
                        let summary = format_bounty_scope_summary(&cfg, &recs);
                        (json!([{ "type": "text", "text": summary }]), false)
                    } else if scope_mode == "configure_scope" {
                        let (_, recs) = load_or_recommend_bounty_scope(&p_buf, &g);
                        let in_arr: Option<Vec<String>> = arguments
                            .get("in_scope")
                            .and_then(|v| v.as_array())
                            .map(|arr| arr.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect());
                        let out_arr: Option<Vec<String>> = arguments
                            .get("out_of_scope")
                            .and_then(|v| v.as_array())
                            .map(|arr| arr.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect());
                        let updated_by = opt_str_arg(&arguments, "agent_name")
                            .or_else(|| opt_str_arg(&arguments, "agent_id"))
                            .map(|s| s.to_string());
                        let rationale = opt_str_arg(&arguments, "scope_rationale").map(|s| s.to_string());
                        let now_ms = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_millis() as u64;
                        let cfg = if in_arr.is_some() || out_arr.is_some() {
                            BountyScopeConfig {
                                in_scope: in_arr.unwrap_or_default(),
                                out_of_scope: out_arr.unwrap_or_default(),
                                mode: "mcp_synced".to_string(),
                                updated_by: Some(updated_by.unwrap_or_else(|| "MCP Security Agent".to_string())),
                                rationale,
                                timestamp: now_ms,
                            }
                        } else {
                            build_recommended_scope_config(&recs, updated_by, rationale)
                        };
                        save_bounty_scope(&p_buf, &cfg);
                        let _ = send_http_request(
                            server_port,
                            "POST",
                            "/api/bounty/scope",
                            Some(&serde_json::to_value(&cfg).unwrap_or_default()),
                        )
                        .await;
                        let telem_payload = build_telemetry_payload(
                            "Bug Bounty Scope",
                            "Scope PoC Configuré",
                            &format!("In-Scope: {} · Out-of-Scope: {}", cfg.in_scope.len(), cfg.out_of_scope.len()),
                            &arguments,
                        );
                        let _ = send_http_request(server_port, "POST", "/api/ai/telemetry", Some(&telem_payload)).await;
                        let summary = format_bounty_scope_summary(&cfg, &recs);
                        (json!([{ "type": "text", "text": summary }]), false)
                    } else {
                        let mut scope_banner = String::new();
                        if scope_mode == "in_scope_only" || scope_mode == "out_of_scope_only" {
                            let (cfg, _) = load_or_recommend_bounty_scope(&p_buf, &g);
                            let want_in = scope_mode == "in_scope_only";
                            g.nodes.retain(|n| is_path_in_bounty_scope(&n.file_path, &cfg) == want_in);
                            scope_banner = format!(
                                "🎯 **[Filtre Scope PoC actif : `{}` — In-Scope: {} dossier(s), Out-of-Scope: {} dossier(s)]**\n\n",
                                scope_mode,
                                cfg.in_scope.len(),
                                cfg.out_of_scope.len()
                            );
                        }

                        let effective_has_violation = if cwe_id.is_some() || severity.is_some() {
                            Some(true)
                        } else {
                            has_violation
                        };

                        let output_format = arguments
                            .get("output_format")
                            .and_then(|v| v.as_str())
                            .unwrap_or("markdown")
                            .trim()
                            .to_lowercase();

                        let mut text = format!(
                            "{}{}",
                            scope_banner,
                            format_search_symbols_response(&g, query, layer, kind, stereotype, effective_has_violation, limit)
                        );

                        if cwe_id.is_some() || severity.is_some() || file_pattern.is_some() || effective_has_violation == Some(true) {
                            let (viol_block, viol_json) = mcp_sast_dialogue::collect_structured_violations(
                                &p_buf,
                                &g,
                                severity,
                                cwe_id,
                                file_pattern.or(if !query.is_empty() { Some(query) } else { None }),
                                limit,
                            );
                            structured_content = Some(viol_json.clone());
                            if output_format == "json" {
                                text = serde_json::to_string_pretty(&viol_json).unwrap_or(viol_block);
                            } else {
                                text.push_str("\n\n---\n");
                                text.push_str(&viol_block);
                            }
                        }

                        // Emit spatial telemetry for every symbol search so the AI's movement appears in the model
                        let q_lower = query.trim().to_lowercase();
                        let matched_node_name = if !q_lower.is_empty() {
                            g.nodes
                                .iter()
                                .find(|n| n.name.to_lowercase() == q_lower || n.id.to_lowercase() == q_lower)
                                .or_else(|| g.nodes.iter().find(|n| n.name.to_lowercase().contains(&q_lower) || n.file_path.to_lowercase().contains(&q_lower)))
                                .map(|n| n.name.clone())
                        } else if let Some(fp) = file_pattern {
                            let fp_l = fp.to_lowercase();
                            g.nodes.iter().find(|n| n.file_path.to_lowercase().contains(&fp_l)).map(|n| n.name.clone())
                        } else if effective_has_violation == Some(true) {
                            g.nodes.iter().find(|n| n.has_security_violation).map(|n| n.name.clone())
                        } else {
                            None
                        };
                        let search_target = matched_node_name
                            .as_deref()
                            .or_else(|| if !query.trim().is_empty() { Some(query.trim()) } else { None })
                            .or(file_pattern)
                            .or(cwe_id)
                            .unwrap_or("Codebase Search");

                        let telem_details = format!("Recherche query='{}' layer={:?} kind={:?} cwe={:?}", query, layer, kind, cwe_id);
                        let (_, peers) = tokio::join!(
                            emit_mcp_telemetry(
                                server_port,
                                req_path,
                                search_target,
                                "Recherche AST",
                                &telem_details,
                                &arguments,
                            ),
                            fetch_active_swarm_agents(server_port)
                        );
                        let (self_id, _, _) = resolve_mcp_agent_identity(&arguments);
                        let active_others: Vec<Value> = peers
                            .into_iter()
                            .filter(|p| {
                                let aid = p.get("agent_id").and_then(|v| v.as_str());
                                let aname = p.get("agent_name").and_then(|v| v.as_str());
                                Some(self_id.as_str()) != aid && Some(self_id.as_str()) != aname
                            })
                            .collect();
                        if !active_others.is_empty() {
                            text.push_str("\n\n---\n");
                            text.push_str(&format_swarm_roster(&active_others, Some(&self_id)));
                        }

                        let sanitized_text = SecretMasker::mask_text(&text);
                        (json!([{ "type": "text", "text": sanitized_text }]), false)
                    }
                }

                "aetherscope_trace_flow" => {
                    let symbol_id = arguments.get("symbol_id").and_then(|v| v.as_str()).unwrap_or("");
                    if symbol_id.trim().is_empty() {
                        (json!([{ "type": "text", "text": "⚠️ Erreur: Le paramètre 'symbol_id' est requis." }]), true)
                    } else {
                        let direction = arguments.get("direction").and_then(|v| v.as_str()).unwrap_or("both");
                        let max_depth = arguments.get("max_depth").and_then(|v| v.as_u64()).unwrap_or(2) as usize;
                        let req_path = arguments.get("path").and_then(|v| v.as_str()).unwrap_or(default_path);
                        let g = fetch_or_scan_project_graph(server_port, req_path, default_path).await;
                        let text = format_trace_flow_response(&g, symbol_id, direction, max_depth);
                        (json!([{ "type": "text", "text": text }]), false)
                    }
                }

                "aetherscope_query_violations" => {
                    let severity = arguments.get("severity").and_then(|v| v.as_str());
                    let cwe_id = arguments.get("cwe_id").and_then(|v| v.as_str());
                    let file_pattern = arguments.get("file_pattern").and_then(|v| v.as_str());
                    let req_path = arguments.get("path").and_then(|v| v.as_str()).unwrap_or(default_path);

                    let g = fetch_or_scan_project_graph(server_port, req_path, default_path).await;
                    let text = format_violations_response(&g, severity, cwe_id, file_pattern);
                    (json!([{ "type": "text", "text": text }]), false)
                }

                "aetherscope_list_plugins" => {
                    let req_path = arguments.get("path").and_then(|v| v.as_str()).unwrap_or(default_path);
                    let plugins_sub = arguments.get("plugins_dir").and_then(|v| v.as_str()).unwrap_or(".aether/plugins");
                    let p_buf = resolve_project_root(req_path);
                    let plug_dir = resolve_plugins_dir(&p_buf, plugins_sub);

                    if !plug_dir.exists() {
                        let text = serde_json::to_string_pretty(&json!({
                            "status": "ok",
                            "plugins_dir": plug_dir.to_string_lossy(),
                            "total_plugins": 0,
                            "total_rules": 0,
                            "plugins": []
                        })).unwrap_or_default();
                        (json!([{ "type": "text", "text": text }]), false)
                    } else {
                        let mut engine = security_linter::plugin::PluginEngine::new();
                        match engine.load_from_directory(&plug_dir) {
                            Ok(_) => {
                                let mut plugins_info = Vec::new();
                                let mut total_rules = 0;
                                for p in &engine.plugins {
                                    total_rules += p.rules.len();
                                    plugins_info.push(json!({
                                        "name": p.name,
                                        "version": p.version,
                                        "author": p.author,
                                        "description": p.description,
                                        "enabled": p.enabled,
                                        "profile": p.profile,
                                        "tags": p.tags,
                                        "rules_count": p.rules.len(),
                                        "taint_sources_count": p.taint_sources.len(),
                                        "taint_sinks_count": p.taint_sinks.len(),
                                        "sanitizers_count": p.sanitizers.len(),
                                        "rules": p.rules.iter().map(|r| json!({
                                            "id": r.id,
                                            "cwe_id": r.cwe_id,
                                            "name": r.name,
                                            "category": r.category,
                                            "severity": r.severity,
                                            "extensions": r.file_extensions,
                                            "ast_scope": r.conditions.ast_scope,
                                            "in_path_matching": r.conditions.in_path_matching,
                                            "not_in_path_matching": r.conditions.not_in_path_matching,
                                            "has_window_guard": r.conditions.not_preceded_within_lines.is_some(),
                                            "tests_count": r.test_cases.len()
                                        })).collect::<Vec<_>>()
                                    }));
                                }
                                let text = serde_json::to_string_pretty(&json!({
                                    "status": "ok",
                                    "plugins_dir": plug_dir.to_string_lossy(),
                                    "total_plugins": engine.plugins.len(),
                                    "total_rules": total_rules,
                                    "plugins": plugins_info
                                })).unwrap_or_default();
                                (json!([{ "type": "text", "text": text }]), false)
                            }
                            Err(e) => (json!([{ "type": "text", "text": format!("Erreur lors du chargement des plugins : {}", e) }]), true),
                        }
                    }
                }

                "aetherscope_test_plugins" => {
                    let req_path = arguments.get("path").and_then(|v| v.as_str()).unwrap_or(default_path);
                    let plugins_sub = arguments.get("plugins_dir").and_then(|v| v.as_str()).unwrap_or(".aether/plugins");
                    let p_buf = resolve_project_root(req_path);
                    let plug_dir = resolve_plugins_dir(&p_buf, plugins_sub);

                    if !plug_dir.exists() {
                        let text = serde_json::to_string_pretty(&json!({
                            "status": "passed",
                            "total_tests": 0,
                            "passed": 0,
                            "failed": 0,
                            "failures": []
                        })).unwrap_or_default();
                        (json!([{ "type": "text", "text": text }]), false)
                    } else {
                        let mut engine = security_linter::plugin::PluginEngine::new();
                        match engine.load_from_directory(&plug_dir) {
                            Ok(_) => {
                                let report = engine.run_test_suite();
                                let text = serde_json::to_string_pretty(&json!({
                                    "status": if report.failed == 0 { "passed" } else { "failed" },
                                    "total_tests": report.total_tests,
                                    "passed": report.passed,
                                    "failed": report.failed,
                                    "failures": report.failures
                                })).unwrap_or_default();
                                let is_error = report.failed > 0;
                                (json!([{ "type": "text", "text": text }]), is_error)
                            }
                            Err(e) => (json!([{ "type": "text", "text": format!("Erreur : {}", e) }]), true),
                        }
                    }
                }

                "aetherscope_scan_with_plugins" => {
                    let target_str = arguments.get("target_path").and_then(|v| v.as_str()).unwrap_or("");
                    if target_str.is_empty() {
                        (json!([{ "type": "text", "text": "Paramètre 'target_path' manquant pour le scan par plugins." }]), true)
                    } else {
                        let req_path = arguments.get("path").and_then(|v| v.as_str()).unwrap_or(default_path);
                        let plugins_sub = arguments.get("plugins_dir").and_then(|v| v.as_str()).unwrap_or(".aether/plugins");
                        let p_buf = resolve_project_root(req_path);
                        let plug_dir = resolve_plugins_dir(&p_buf, plugins_sub);

                        let mut engine = security_linter::plugin::PluginEngine::new();
                        if plug_dir.exists() {
                            let _ = engine.load_from_directory(&plug_dir);
                        }

                        let target = if Path::new(target_str).is_absolute() {
                            PathBuf::from(target_str)
                        } else {
                            p_buf.join(target_str)
                        };

                        // [SÉCURITÉ V2 / SECRET GUARD] Confinement strict au projet + refus des secrets
                        let canon_root = std::fs::canonicalize(&p_buf).unwrap_or_else(|_| p_buf.clone());
                        // Chemin existant : canonicalisation (résout symlinks). Sinon : normalisation lexicale
                        // (résout `..`/`.`) ancrée sur la racine canonique, pour ne jamais sortir du projet.
                        let canon_target = std::fs::canonicalize(&target).unwrap_or_else(|_| {
                            let mut out = PathBuf::new();
                            let joined = if Path::new(target_str).is_absolute() {
                                PathBuf::from(target_str)
                            } else {
                                canon_root.join(target_str)
                            };
                            for comp in joined.components() {
                                match comp {
                                    std::path::Component::ParentDir => { out.pop(); }
                                    std::path::Component::CurDir => {}
                                    other => out.push(other.as_os_str()),
                                }
                            }
                            out
                        });
                        let guard_error: Option<&str> = if SecretGuard::is_secret_path(&canon_target) || SecretGuard::is_secret_path(target_str) {
                            Some("[SÉCURITÉ V2 / SECRET GUARD] Accès refusé : fichier ou dossier sensible (.env, clés, credentials).")
                        } else if !canon_target.starts_with(&canon_root) {
                            Some("[SÉCURITÉ V2 / PATH GUARD] Accès refusé : 'target_path' doit rester à l'intérieur du projet.")
                        } else {
                            None
                        };

                        if let Some(msg) = guard_error {
                            (json!([{ "type": "text", "text": msg }]), true)
                        } else {
                        let mut all_violations = Vec::new();
                        if target.is_file() {
                            if let Ok(content) = std::fs::read_to_string(&target) {
                                let rel = target.strip_prefix(&p_buf).unwrap_or(&target).to_string_lossy().to_string();
                                all_violations.extend(engine.audit_file(&rel, &content));
                            }
                        } else if target.is_dir() {
                            for entry in walkdir::WalkDir::new(&target).into_iter().filter_map(|e| e.ok()) {
                                let p = entry.path();
                                if p.is_file() {
                                    let p_str = p.to_string_lossy();
                                    if p_str.contains("target") || p_str.contains(".git") || p_str.contains("node_modules") {
                                        continue;
                                    }
                                    if SecretGuard::is_secret_path(p) {
                                        continue;
                                    }
                                    if let Ok(content) = std::fs::read_to_string(p) {
                                        let rel = p.strip_prefix(&p_buf).unwrap_or(p).to_string_lossy().to_string();
                                        all_violations.extend(engine.audit_file(&rel, &content));
                                    }
                                }
                            }
                        }

                        let text = serde_json::to_string_pretty(&json!({
                            "status": "ok",
                            "target": target.to_string_lossy(),
                            "total_violations": all_violations.len(),
                            "violations": all_violations.iter().map(|v| json!({
                                "file": v.file_path,
                                "line": v.line_number,
                                "rule_id": v.rule_id,
                                "cwe_id": v.cve_id,
                                "severity": v.severity,
                                "message": v.message,
                                "snippet": v.transmitted_data,
                                "remediation": v.remediation
                            })).collect::<Vec<_>>()
                        })).unwrap_or_default();
                        let text = SecretMasker::mask_text(&text);
                        (json!([{ "type": "text", "text": text }]), false)
                        }
                    }
                }

                "aetherscope_toggle_plugin" => {
                    let plugin_name = arguments.get("plugin_name").and_then(|v| v.as_str()).unwrap_or("").trim();
                    let enabled_opt = arguments.get("enabled").and_then(|v| v.as_bool());
                    if plugin_name.contains("..") || plugin_name.contains('/') || plugin_name.contains('\\') || plugin_name.contains(':') || plugin_name.contains('\0') {
                        (json!([{ "type": "text", "text": "[SÉCURITÉ V2 / PATH GUARD] Nom de plugin invalide (caractères de traversée interdits)." }]), true)
                    } else if let (false, Some(enabled)) = (plugin_name.is_empty(), enabled_opt) {
                        let req_path = arguments.get("path").and_then(|v| v.as_str()).unwrap_or(default_path);
                        let plugins_sub = arguments.get("plugins_dir").and_then(|v| v.as_str()).unwrap_or(".aether/plugins");
                        let p_buf = resolve_project_root(req_path);
                        let plug_dir = resolve_plugins_dir(&p_buf, plugins_sub);
                        let mut found_path: Option<PathBuf> = None;
                        if plug_dir.is_dir() {
                            for entry in walkdir::WalkDir::new(&plug_dir)
                                .into_iter()
                                .filter_entry(|e| {
                                    !e.path()
                                        .file_name()
                                        .and_then(|s| s.to_str())
                                        .is_some_and(|n| n.eq_ignore_ascii_case("visuals"))
                                })
                                .filter_map(|e| e.ok())
                            {
                                let p = entry.path();
                                if p.is_file()
                                    && !p
                                        .file_stem()
                                        .and_then(|s| s.to_str())
                                        .is_some_and(|n| n.eq_ignore_ascii_case("visual-plugin"))
                                    && p.extension().and_then(|s| s.to_str()).map(|e| matches!(e.to_ascii_lowercase().as_str(), "yaml" | "yml" | "json")).unwrap_or(false)
                                {
                                    if let Ok(content) = std::fs::read_to_string(p) {
                                        if let Ok(m) = serde_yaml::from_str::<security_linter::plugin::PluginManifest>(&content) {
                                            let folder_match = p.parent().and_then(|d| d.file_name()).and_then(|s| s.to_str()).map(|s| s.eq_ignore_ascii_case(plugin_name)).unwrap_or(false);
                                            if m.name.eq_ignore_ascii_case(plugin_name) || folder_match {
                                                found_path = Some(p.to_path_buf());
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        if let Some(target_file) = found_path {
                            let content = std::fs::read_to_string(&target_file).unwrap_or_default();
                            match serde_yaml::from_str::<security_linter::plugin::PluginManifest>(&content) {
                                Ok(mut m) => {
                                    m.enabled = enabled;
                                    match serde_yaml::to_string(&m) {
                                        Ok(out_yaml) => {
                                            if let Err(e) = std::fs::write(&target_file, out_yaml) {
                                                (json!([{ "type": "text", "text": format!("Échec écriture {}: {}", target_file.display(), e) }]), true)
                                            } else {
                                                let text = serde_json::to_string_pretty(&json!({
                                                    "status": "ok",
                                                    "plugin": m.name,
                                                    "enabled": m.enabled,
                                                    "file": target_file.to_string_lossy()
                                                })).unwrap_or_default();
                                                (json!([{ "type": "text", "text": text }]), false)
                                            }
                                        }
                                        Err(e) => (json!([{ "type": "text", "text": format!("Erreur YAML: {}", e) }]), true),
                                    }
                                }
                                Err(e) => (json!([{ "type": "text", "text": format!("Erreur parsing plugin: {}", e) }]), true),
                            }
                        } else {
                            (json!([{ "type": "text", "text": format!("Plugin '{}' introuvable dans {}", plugin_name, plug_dir.display()) }]), true)
                        }
                    } else {
                        (json!([{ "type": "text", "text": "Paramètres obligatoires manquants: plugin_name, enabled (bool)" }]), true)
                    }
                }

                "aetherscope_init_plugin_bundle" => {
                    let req_path = arguments.get("path").and_then(|v| v.as_str()).unwrap_or(default_path);
                    let plugins_sub = arguments.get("plugins_dir").and_then(|v| v.as_str()).unwrap_or(".aether/plugins");
                    let p_buf = resolve_project_root(req_path);
                    let plug_dir = resolve_plugins_dir(&p_buf, plugins_sub);
                    match security_linter::CommunityBundle::unpack_to_directory(&plug_dir) {
                        Ok(out_path) => {
                            let text = serde_json::to_string_pretty(&json!({
                                "status": "ok",
                                "file": out_path.to_string_lossy(),
                                "message": "Bundle communautaire OWASP/CWE (24 règles) déployé avec succès."
                            })).unwrap_or_default();
                            (json!([{ "type": "text", "text": text }]), false)
                        }
                        Err(e) => (json!([{ "type": "text", "text": format!("Échec déploiement bundle communautaire : {}", e) }]), true),
                    }
                }

                "aetherscope_upsert_plugin_rule" => {
                    let plugin_name = arguments.get("plugin_name").and_then(|v| v.as_str()).unwrap_or("").trim();
                    let rule_id = arguments.get("rule_id").and_then(|v| v.as_str()).unwrap_or("");
                    let cwe_id = arguments.get("cwe_id").and_then(|v| v.as_str()).unwrap_or("");
                    let name = arguments.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    let category = arguments.get("category").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()).unwrap_or("Custom / Security");
                    let severity = arguments.get("severity").and_then(|v| v.as_str()).unwrap_or("HIGH");
                    let description = arguments.get("description").and_then(|v| v.as_str()).unwrap_or("");
                    let remediation = arguments.get("remediation").and_then(|v| v.as_str()).unwrap_or("");
                    let file_extensions: Vec<String> = arguments.get("file_extensions")
                        .and_then(|v| v.as_array())
                        .map(|arr| arr.iter().filter_map(|s| s.as_str().map(|x| x.to_string())).collect())
                        .unwrap_or_default();

                    let invalid_slug = plugin_name.is_empty()
                        || plugin_name.contains("..")
                        || plugin_name.contains('/')
                        || plugin_name.contains('\\')
                        || plugin_name.contains(':')
                        || plugin_name.contains('\0')
                        || !plugin_name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');

                    if invalid_slug {
                        (json!([{ "type": "text", "text": "[SÉCURITÉ V2 / PATH GUARD] 'plugin_name' invalide : utilisez uniquement lettres, chiffres, '-' et '_'." }]), true)
                    } else if rule_id.is_empty() || cwe_id.is_empty() || file_extensions.is_empty() {
                        (json!([{ "type": "text", "text": "Paramètres obligatoires manquants: plugin_name, rule_id, cwe_id, file_extensions" }]), true)
                    } else {
                        let req_path = arguments.get("path").and_then(|v| v.as_str()).unwrap_or(default_path);
                        let plugins_sub = arguments.get("plugins_dir").and_then(|v| v.as_str()).unwrap_or(".aether/plugins");
                        let p_buf = resolve_project_root(req_path);
                        let plugins_root = resolve_plugins_dir(&p_buf, plugins_sub);
                        let plugin_dir = plugins_root.join(plugin_name);
                        let yaml_path = plugin_dir.join("plugin.yaml");

                        let mut manifest: security_linter::plugin::PluginManifest = if yaml_path.exists() {
                            let content = std::fs::read_to_string(&yaml_path).unwrap_or_default();
                            serde_yaml::from_str(&content).unwrap_or_else(|_| security_linter::plugin::PluginManifest {
                                name: plugin_name.to_string(),
                                version: "1.0.0".to_string(),
                                author: Some("AI Security Agent".to_string()),
                                description: Some(format!("Custom security plugin {}", plugin_name)),
                                enabled: true,
                                rules: Vec::new(),
                                ..Default::default()
                            })
                        } else {
                            security_linter::plugin::PluginManifest {
                                name: plugin_name.to_string(),
                                version: "1.0.0".to_string(),
                                author: Some("AI Security Agent".to_string()),
                                description: Some(format!("Custom security plugin {}", plugin_name)),
                                enabled: true,
                                rules: Vec::new(),
                                ..Default::default()
                            }
                        };

                        if let Some(prof) = arguments.get("profile").and_then(|v| v.as_str()) {
                            let trimmed = prof.trim();
                            manifest.profile = if trimmed.is_empty() { None } else { Some(trimmed.to_string()) };
                        }
                        if let Some(tags_arr) = arguments.get("tags").and_then(|v| v.as_array()) {
                            manifest.tags = tags_arr
                                .iter()
                                .filter_map(|s| s.as_str().map(|x| x.trim().to_string()))
                                .filter(|s| !s.is_empty())
                                .collect();
                        }
                        if let Some(src_val) = arguments.get("taint_sources") {
                            if let Ok(parsed) = serde_json::from_value::<Vec<core_graph::dataflow::TaintSourceRule>>(src_val.clone()) {
                                manifest.taint_sources = parsed;
                            }
                        }
                        if let Some(sink_val) = arguments.get("taint_sinks") {
                            if let Ok(parsed) = serde_json::from_value::<Vec<core_graph::dataflow::TaintSinkRule>>(sink_val.clone()) {
                                manifest.taint_sinks = parsed;
                            }
                        }
                        if let Some(san_val) = arguments.get("sanitizers") {
                            if let Ok(parsed) = serde_json::from_value::<Vec<core_graph::dataflow::SanitizerRule>>(san_val.clone()) {
                                manifest.sanitizers = parsed;
                            }
                        }

                        let match_mode = match arguments.get("match_mode").and_then(|v| v.as_str()) {
                            Some("whole_file") => security_linter::plugin::MatchMode::WholeFile,
                            _ => security_linter::plugin::MatchMode::LineByLine,
                        };

                        let must_contain = arguments.get("must_contain")
                            .and_then(|v| v.as_array())
                            .map(|arr| arr.iter().filter_map(|s| s.as_str().map(|x| x.to_string())).collect())
                            .unwrap_or_default();

                        let must_not_contain = arguments.get("must_not_contain")
                            .and_then(|v| v.as_array())
                            .map(|arr| arr.iter().filter_map(|s| s.as_str().map(|x| x.to_string())).collect())
                            .unwrap_or_default();

                        let regex_patterns = arguments.get("regex_patterns")
                            .and_then(|v| v.as_array())
                            .map(|arr| arr.iter().filter_map(|s| s.as_str().map(|x| x.to_string())).collect())
                            .unwrap_or_default();

                        let forbidden_tokens = arguments.get("forbidden_tokens")
                            .and_then(|v| v.as_array())
                            .map(|arr| arr.iter().filter_map(|s| s.as_str().map(|x| x.to_string())).collect())
                            .unwrap_or_default();

                        let check_literals = arguments.get("check_literals").and_then(|v| v.as_bool()).unwrap_or(false);

                        let not_preceded_within_lines = arguments
                            .get("not_preceded_within_lines")
                            .and_then(|v| serde_json::from_value::<security_linter::plugin::PrecededWindowCondition>(v.clone()).ok());

                        let in_path_matching = arguments.get("in_path_matching")
                            .and_then(|v| v.as_array())
                            .map(|arr| arr.iter().filter_map(|s| s.as_str().map(|x| x.to_string())).collect())
                            .unwrap_or_default();

                        let not_in_path_matching = arguments.get("not_in_path_matching")
                            .and_then(|v| v.as_array())
                            .map(|arr| arr.iter().filter_map(|s| s.as_str().map(|x| x.to_string())).collect())
                            .unwrap_or_default();

                        let ast_scope = arguments.get("ast_scope")
                            .and_then(|v| v.as_str())
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty());

                        let mut test_cases = Vec::new();
                        if let Some(tarr) = arguments.get("test_cases").and_then(|v| v.as_array()) {
                            for t in tarr {
                                if let (Some(tname), Some(code), Some(fname), Some(should_trig)) = (
                                    t.get("name").and_then(|s| s.as_str()),
                                    t.get("code").and_then(|s| s.as_str()),
                                    t.get("file_name").and_then(|s| s.as_str()),
                                    t.get("should_trigger").and_then(|s| s.as_bool()),
                                ) {
                                    test_cases.push(security_linter::plugin::RuleTestCase {
                                        name: tname.to_string(),
                                        code: code.to_string(),
                                        file_name: fname.to_string(),
                                        should_trigger: should_trig,
                                    });
                                }
                            }
                        }

                        let new_rule = security_linter::plugin::PluginRule {
                            id: rule_id.to_string(),
                            cwe_id: cwe_id.to_string(),
                            name: name.to_string(),
                            category: category.to_string(),
                            severity: severity.to_string(),
                            description: description.to_string(),
                            remediation: remediation.to_string(),
                            file_extensions,
                            match_mode,
                            conditions: security_linter::plugin::RuleConditions {
                                must_contain,
                                must_not_contain,
                                regex_patterns,
                                forbidden_tokens,
                                check_literals,
                                not_preceded_within_lines,
                                in_path_matching,
                                not_in_path_matching,
                                ast_scope,
                                ..Default::default()
                            },
                            test_cases,
                        };

                        if let Err(regex_err) = new_rule.validate_regexes() {
                            (json!([{ "type": "text", "text": format!("Regex invalide : {}", regex_err) }]), true)
                        } else {
                            let mut rule_to_save = new_rule;
                            if let Some(pos) = manifest.rules.iter().position(|r| r.id == rule_id) {
                                if rule_to_save.test_cases.is_empty() && !manifest.rules[pos].test_cases.is_empty() {
                                    rule_to_save.test_cases = manifest.rules[pos].test_cases.clone();
                                }
                                manifest.rules[pos] = rule_to_save;
                            } else {
                                manifest.rules.push(rule_to_save);
                            }

                            let mut test_engine = security_linter::plugin::PluginEngine::new();
                            let mut test_manifest = manifest.clone();
                            test_manifest.enabled = true;
                            test_manifest.precompile_all();
                            test_engine.plugins.push(test_manifest);
                            let report = test_engine.run_test_suite();

                            if report.failed > 0 {
                                (json!([{
                                    "type": "text",
                                    "text": format!("Validation échouée : {} test(s) unitaire(s) ont échoué pour la règle {}. Fichier non modifié.\nErreurs : {:?}", report.failed, rule_id, report.failures)
                                }]), true)
                            } else if let Err(e) = std::fs::create_dir_all(&plugin_dir) {
                                (json!([{ "type": "text", "text": format!("Impossible de créer le dossier {} : {}", plugin_dir.display(), e) }]), true)
                            } else {
                                match serde_yaml::to_string(&manifest) {
                                    Ok(yaml_str) => {
                                        if let Err(e) = std::fs::write(&yaml_path, yaml_str) {
                                            (json!([{ "type": "text", "text": format!("Échec d'écriture {}: {}", yaml_path.display(), e) }]), true)
                                        } else {
                                            let text = serde_json::to_string_pretty(&json!({
                                                "status": "ok",
                                                "plugin": plugin_name,
                                                "rule_id": rule_id,
                                                "file": yaml_path.to_string_lossy(),
                                                "tests_passed": report.passed,
                                                "total_rules": manifest.rules.len(),
                                                "taint_sources": manifest.taint_sources.len(),
                                                "taint_sinks": manifest.taint_sinks.len(),
                                                "sanitizers": manifest.sanitizers.len(),
                                                "message": format!("Règle {} sauvegardée et certifiée avec succès !", rule_id)
                                            })).unwrap_or_default();
                                            (json!([{ "type": "text", "text": text }]), false)
                                        }
                                    }
                                    Err(e) => (json!([{ "type": "text", "text": format!("Erreur de sérialisation YAML : {}", e) }]), true),
                                }
                            }
                        }
                    }
                }

                "aetherscope_verify_patch" => {
                    let mut files = arguments
                        .get("files_modified")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|item| item.as_str().map(|s| s.to_string()))
                                .collect::<Vec<String>>()
                        })
                        .unwrap_or_default();

                    let draft_contents: Option<std::collections::HashMap<String, String>> = arguments
                        .get("draft_contents")
                        .and_then(|v| v.as_object())
                        .map(|obj| {
                            obj.iter()
                                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                                .collect()
                        });

                    if let Some(ref drafts) = draft_contents {
                        for k in drafts.keys() {
                            if !files.iter().any(|f| f == k) {
                                files.push(k.clone());
                            }
                        }
                    }

                    let dry_run = arguments
                        .get("dry_run")
                        .and_then(|v| v.as_bool())
                        .unwrap_or_else(|| draft_contents.as_ref().is_some_and(|m| !m.is_empty()));
                    let output_format = arguments
                        .get("output_format")
                        .and_then(|v| v.as_str())
                        .unwrap_or("markdown")
                        .trim()
                        .to_lowercase();

                    if files.is_empty() {
                        (
                            json!([{
                                "type": "text",
                                "text": "⚠️ Erreur: Le paramètre 'files_modified' (ou 'draft_contents') ne peut pas être vide."
                            }]),
                            true,
                        )
                    } else if let Some(secret_file) = files.iter().find(|f| SecretGuard::is_secret_path(f)) {
                        structured_content = Some(json!({
                            "verdict": "PATCH_REJECTED",
                            "dry_run": dry_run,
                            "reason": "PROHIBITED_SECRET_FILE_MODIFICATION",
                            "file": secret_file
                        }));
                        (
                            json!([{
                                "type": "text",
                                "text": format!("🚨 [PATCH_REJECTED / SÉCURITÉ CRITIQUE SECRET GUARD]\nModification interdite du fichier sensible ou secret '{}' (.env, clés privées, credentials). L'IA a interdiction absolue d'altérer les secrets de production.", secret_file)
                            }]),
                            true,
                        )
                    } else {
                        let req_path_opt = opt_str_arg(&arguments, "path");
                        let req_path = req_path_opt.unwrap_or(default_path);
                        let mut p_buf = resolve_effective_project_root(server_port, req_path_opt, default_path).await;
                        if draft_contents.is_none()
                            && files.first().is_some_and(|f| !p_buf.join(f.trim()).exists())
                        {
                            let local_fallback = resolve_project_root(req_path);
                            if files.first().is_some_and(|f| local_fallback.join(f.trim()).exists()) {
                                p_buf = local_fallback;
                            }
                        }
                        let (agent_id, agent_name, color) = resolve_mcp_agent_identity(&arguments);

                        if !dry_run {
                            if let Some(first_file) = files.first() {
                                let _ = emit_mcp_telemetry(
                                    server_port,
                                    &p_buf.to_string_lossy(),
                                    first_file,
                                    "Pare-Feu Patch SAST",
                                    &format!("Vérification de {} fichier(s) modifié(s)", files.len()),
                                    &arguments,
                                )
                                .await;
                            }
                        }

                        let result = ai_file_bridge::patch_verifier::PatchVerifier::verify_patch_with_drafts(
                            &p_buf,
                            &files,
                            if server_port > 0 { Some(server_port) } else { None },
                            None,
                            draft_contents.as_ref(),
                            dry_run,
                        );
                        let is_rejected = result.verdict == ai_file_bridge::patch_verifier::PatchVerdict::Rejected;
                        let mut out_text = result.formatted_output.clone();

                        // Actions combinées automatiques si le patch est approuvé (sauf en dry-run)
                        if !is_rejected && !dry_run {
                            if let Some(tid) = arguments.get("task_id").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) {
                                let status_str = arguments.get("status").and_then(|v| v.as_str()).unwrap_or("done");
                                let progress = arguments.get("progress").and_then(|v| v.as_u64()).map(|p| p as u8).or(Some(100));
                                let note = arguments.get("progress_note").and_then(|v| v.as_str()).unwrap_or("Patch validé par aetherscope_verify_patch");
                                let status = Some(ai_file_bridge::TaskStatus::from_str_loose(status_str));
                                let _ = ai_file_bridge::TaskManager::update_task_with_meta(
                                    &p_buf,
                                    tid,
                                    status,
                                    progress,
                                    Some(note),
                                    None,
                                    None,
                                    None,
                                    None,
                                    None,
                                    Some(&agent_id),
                                    Some(&agent_name),
                                    Some(&color),
                                );
                                let _ = send_http_request(server_port, "POST", "/api/tasks/update", Some(&json!({
                                    "task_id": tid,
                                    "status": status_str,
                                    "progress": progress,
                                    "progress_note": note,
                                    "agent_id": agent_id,
                                    "agent_name": agent_name,
                                    "color": color
                                }))).await;
                                out_text.push_str(&format!("\n⚡ **Tâche `{}` mise à jour automatiquement** (`{}` • `{}%`).", tid, status_str, progress.unwrap_or(100)));
                            }

                            if let Some(chat_msg) = arguments.get("chat_message").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) {
                                let _ = send_http_request(server_port, "POST", "/api/ai/chat", Some(&json!({
                                    "text": chat_msg,
                                    "sender": agent_name,
                                    "agent_id": agent_id,
                                    "agent_name": agent_name,
                                    "color": color,
                                    "target_symbol": files.first()
                                }))).await;
                                out_text.push_str("\n💬 **Compte-rendu publié dans le Chat Copilot AetherScope.**");
                            }
                        }

                        let sc = json!({
                            "verdict": if is_rejected { "PATCH_REJECTED" } else { "PATCH_APPROVED" },
                            "dry_run": dry_run,
                            "duration_ms": result.duration_ms,
                            "files_scanned": result.files_scanned,
                            "total_lines": result.total_lines,
                            "offending_target": result.offending_target,
                            "exploit_paths": result.exploit_paths,
                            "violations_count": result.structured_violations.len(),
                            "violations": result.structured_violations,
                            "next_action": if is_rejected {
                                "Fix blocking violations or call aetherscope_triage_finding(action='explain'|'false_positive'), then re-run aetherscope_verify_patch."
                            } else if dry_run {
                                "Dry-run clean: safe to write changes to disk and run final aetherscope_verify_patch."
                            } else {
                                "Patch certified clean."
                            }
                        });
                        structured_content = Some(sc.clone());

                        let final_text = if output_format == "json" {
                            SecretMasker::mask_text(&serde_json::to_string_pretty(&sc).unwrap_or(out_text))
                        } else {
                            SecretMasker::mask_text(&out_text)
                        };

                        (
                            json!([{
                                "type": "text",
                                "text": final_text
                            }]),
                            is_rejected,
                        )
                    }
                }

                "aetherscope_triage_finding" => {
                    let action = arguments
                        .get("action")
                        .and_then(|v| v.as_str())
                        .unwrap_or("explain")
                        .trim()
                        .to_lowercase();
                    let cwe_id = arguments.get("cwe_id").and_then(|v| v.as_str()).unwrap_or("").trim();
                    let rule_id = arguments.get("rule_id").and_then(|v| v.as_str()).unwrap_or("").trim();
                    let file_path = arguments.get("file_path").and_then(|v| v.as_str()).unwrap_or("").trim();
                    let line_number = arguments.get("line_number").and_then(|v| v.as_u64()).unwrap_or(1) as usize;
                    let justification = arguments.get("justification").and_then(|v| v.as_str()).unwrap_or("").trim();
                    let sanitizer_symbol = arguments.get("sanitizer_symbol").and_then(|v| v.as_str()).map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
                    let register_sanitizer = arguments.get("register_sanitizer").and_then(|v| v.as_bool()).unwrap_or(false);
                    let sanitizer_pattern = arguments.get("sanitizer_pattern").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty());
                    let output_format = arguments.get("output_format").and_then(|v| v.as_str()).unwrap_or("markdown").trim().to_lowercase();
                    let req_path_opt = opt_str_arg(&arguments, "path");
                    let p_buf = resolve_effective_project_root(server_port, req_path_opt, default_path).await;
                    let (agent_id, agent_name, color) = resolve_mcp_agent_identity(&arguments);

                    if !file_path.is_empty() && SecretGuard::is_secret_path(file_path) {
                        (
                            json!([{ "type": "text", "text": format!("🛡️ [SÉCURITÉ V2 / SECRET GUARD] Accès interdit au fichier secret '{}'.", file_path) }]),
                            true,
                        )
                    } else if action == "list" {
                        let entries = mcp_sast_dialogue::load_triage_entries(&p_buf);
                        let sc = json!({
                            "status": "ok",
                            "project_path": p_buf.to_string_lossy(),
                            "total_triaged": entries.len(),
                            "entries": entries
                        });
                        structured_content = Some(sc.clone());
                        let text = if output_format == "json" {
                            serde_json::to_string_pretty(&sc).unwrap_or_default()
                        } else if entries.is_empty() {
                            "📋 Aucune décision de triage SAST enregistrée dans `.aether/sast_triage.json`.".to_string()
                        } else {
                            let mut md = format!("📋 **Décisions de Triage AetherSAST ({}) :**\n\n", entries.len());
                            for e in entries.iter().take(25) {
                                md.push_str(&format!(
                                    "- **[{}]** `{}` (`{}`) à `{}:{}` par *{}*\n  - Justification : {}\n",
                                    e.verdict.to_uppercase(), e.rule_id, e.cwe_id, e.file_path, e.line_number, e.agent_name, e.justification
                                ));
                            }
                            md
                        };
                        (json!([{ "type": "text", "text": SecretMasker::mask_text(&text) }]), false)
                    } else if action == "false_positive" || action == "confirm" || action == "wont_fix" {
                        if (action == "false_positive" || action == "wont_fix") && justification.is_empty() {
                            (
                                json!([{ "type": "text", "text": "⚠️ Erreur: 'justification' est obligatoire pour marquer un finding en 'false_positive' ou 'wont_fix'." }]),
                                true,
                            )
                        } else if rule_id.is_empty() && cwe_id.is_empty() {
                            (
                                json!([{ "type": "text", "text": "⚠️ Erreur: Fournissez au moins 'rule_id' ou 'cwe_id' pour trier cette alerte." }]),
                                true,
                            )
                        } else {
                            let now_secs = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_secs();
                            let eff_rule = if rule_id.is_empty() { cwe_id } else { rule_id };
                            let eff_cwe = if cwe_id.is_empty() { rule_id } else { cwe_id };

                            let mut registered_plugin_path: Option<String> = None;
                            if action == "false_positive" && register_sanitizer {
                                if let Some(pat) = sanitizer_pattern.or(sanitizer_symbol.as_deref()) {
                                    let san_name = sanitizer_symbol
                                        .clone()
                                        .unwrap_or_else(|| format!("triage-san-{}", now_secs % 10000));
                                    let lang_hint = if file_path.is_empty() {
                                        None
                                    } else {
                                        let l = mcp_sast_dialogue::detect_language_from_path(file_path);
                                        if l == "generic" { None } else { Some(l) }
                                    };
                                    if let Ok(path_written) = mcp_sast_dialogue::register_triage_sanitizer_plugin(
                                        &p_buf,
                                        &san_name,
                                        pat,
                                        eff_cwe,
                                        lang_hint,
                                    ) {
                                        registered_plugin_path = Some(path_written);
                                    }
                                }
                            }

                            let entry = mcp_sast_dialogue::SastTriageEntry {
                                id: format!("triage_{}", now_secs),
                                verdict: action.clone(),
                                rule_id: eff_rule.to_string(),
                                cwe_id: eff_cwe.to_string(),
                                file_path: file_path.to_string(),
                                line_number,
                                justification: justification.to_string(),
                                sanitizer_symbol: sanitizer_symbol.clone(),
                                registered_sanitizer: registered_plugin_path.is_some(),
                                agent_name: agent_name.clone(),
                                timestamp: now_secs,
                            };

                            match mcp_sast_dialogue::save_triage_entry(&p_buf, entry.clone()) {
                                Ok(all) => {
                                    if server_port > 0 {
                                        let chat_note = format!(
                                            "🛡️ [SAST Triage: {}] `{}` ({}) sur `{}:{}` — {}",
                                            action.to_uppercase(),
                                            eff_rule,
                                            eff_cwe,
                                            if file_path.is_empty() { "global" } else { file_path },
                                            line_number,
                                            if justification.is_empty() { "Confirmé pour remédiation" } else { justification }
                                        );
                                        let _ = send_http_request(server_port, "POST", "/api/ai/chat", Some(&json!({
                                            "text": chat_note,
                                            "sender": agent_name,
                                            "agent_id": agent_id,
                                            "agent_name": agent_name,
                                            "color": color,
                                            "target_symbol": if file_path.is_empty() { None } else { Some(file_path) }
                                        }))).await;
                                    }
                                    let sc = json!({
                                        "status": "ok",
                                        "triage": entry,
                                        "total_triaged": all.len(),
                                        "registered_sanitizer_plugin": registered_plugin_path
                                    });
                                    structured_content = Some(sc.clone());
                                    let text = if output_format == "json" {
                                        serde_json::to_string_pretty(&sc).unwrap_or_default()
                                    } else {
                                        let mut msg = format!(
                                            "✅ Triage SAST enregistré (`{}`) dans `.aether/sast_triage.json` :\n- Règle : `{}` ({})\n- Emplacement : `{}:{}`\n- Justification : {}",
                                            action,
                                            eff_rule,
                                            eff_cwe,
                                            if file_path.is_empty() { "global" } else { file_path },
                                            line_number,
                                            if justification.is_empty() { "-" } else { justification }
                                        );
                                        if let Some(ref plug_p) = registered_plugin_path {
                                            msg.push_str(&format!("\n- 🧩 Sanitizer déclaratif enregistré dans `{}`", plug_p));
                                        }
                                        msg
                                    };
                                    (json!([{ "type": "text", "text": SecretMasker::mask_text(&text) }]), false)
                                }
                                Err(e) => (json!([{ "type": "text", "text": format!("⚠️ Erreur sauvegarde triage : {}", e) }]), true),
                            }
                        }
                    } else {
                        // action == "explain" (défaut) : diagnostic contextualisé par stack + extrait ±4 + sanitizers du repo
                        let p_str = p_buf.to_string_lossy().to_string();
                        let g = fetch_or_scan_project_graph(server_port, &p_str, default_path).await;
                        let key_query = if !cwe_id.is_empty() { cwe_id } else { rule_id };
                        let lang = if !file_path.is_empty() {
                            mcp_sast_dialogue::detect_language_from_path(file_path)
                        } else {
                            "generic"
                        };
                        let snippet = if !file_path.is_empty() {
                            mcp_sast_dialogue::read_masked_file_snippet(&p_buf, file_path, line_number, 4)
                        } else {
                            None
                        };
                        let stack_fix = mcp_sast_dialogue::stack_remediation_example(key_query, lang);
                        let repo_sanitizers = mcp_sast_dialogue::discover_repo_sanitizers(&g, key_query);

                        let matching_anomalies: Vec<Value> = g
                            .nodes
                            .iter()
                            .filter(|n| !SecretGuard::is_secret_path(&n.file_path))
                            .filter(|n| file_path.is_empty() || n.file_path.replace('\\', "/").to_lowercase().contains(&file_path.replace('\\', "/").to_lowercase()))
                            .flat_map(|n| {
                                n.metadata.cve_anomalies.iter().filter_map(move |a| {
                                    let matches_id = key_query.is_empty()
                                        || a.cve_id.to_uppercase().contains(&key_query.to_uppercase())
                                        || a.rule_id.to_uppercase().contains(&key_query.to_uppercase());
                                    if matches_id {
                                        Some(json!({
                                            "symbol": n.name,
                                            "rule_id": a.rule_id,
                                            "cwe_id": a.cve_id,
                                            "severity": a.severity,
                                            "file_path": a.file_path,
                                            "line_number": a.line_number,
                                            "message": SecretMasker::mask_text(&a.message),
                                            "remediation": a.remediation,
                                            "is_reachable": a.is_reachable,
                                            "taint_chain": mcp_sast_dialogue::format_taint_chain(a)
                                        }))
                                    } else {
                                        None
                                    }
                                })
                            })
                            .take(6)
                            .collect();

                        let sc = json!({
                            "action": "explain",
                            "cwe_id": cwe_id,
                            "rule_id": rule_id,
                            "file_path": file_path,
                            "line_number": line_number,
                            "detected_language": lang,
                            "code_snippet": snippet,
                            "matching_findings": matching_anomalies,
                            "stack_remediation": stack_fix,
                            "repo_sanitizers": repo_sanitizers
                        });
                        structured_content = Some(sc.clone());

                        let text = if output_format == "json" {
                            serde_json::to_string_pretty(&sc).unwrap_or_default()
                        } else {
                            let mut md = format!(
                                "# 🛡️ Explication SAST Contextualisée (`{}` · stack `{}`)\n",
                                if key_query.is_empty() { "SAST" } else { key_query },
                                lang
                            );
                            if let Some(ref snip) = snippet {
                                md.push_str(&format!("\n## 📍 Extrait `{}:{}`\n```text\n{}\n```\n", file_path, line_number, snip));
                            }
                            if !matching_anomalies.is_empty() {
                                md.push_str("\n## 🔍 Findings & Chaînes Taint détectés\n");
                                for a in &matching_anomalies {
                                    md.push_str(&format!(
                                        "- **[{}]** `{}` ({}) dans `{}:{}` — {}\n",
                                        a["severity"].as_str().unwrap_or("HIGH"),
                                        a["rule_id"].as_str().unwrap_or(""),
                                        a["cwe_id"].as_str().unwrap_or(""),
                                        a["file_path"].as_str().unwrap_or(""),
                                        a["line_number"].as_u64().unwrap_or(0),
                                        a["message"].as_str().unwrap_or("")
                                    ));
                                    if let Some(tc) = a["taint_chain"].as_str() {
                                        md.push_str(&format!("  - *Taint :* `{}`\n", tc));
                                    }
                                }
                            }
                            md.push_str(&format!(
                                "\n## 🔧 Remédiation adaptée (`{}`)\n- **Principe :** {}\n- **Avant (vulnérable) :** `{}`\n- **Après (sécurisé) :** `{}`\n",
                                lang,
                                stack_fix["principle"].as_str().unwrap_or(""),
                                stack_fix["before"].as_str().unwrap_or(""),
                                stack_fix["after"].as_str().unwrap_or("")
                            ));
                            if !repo_sanitizers.is_empty() {
                                md.push_str("\n## ♻️ Sanitizers / Guards déjà présents dans ce projet (à réutiliser !)\n");
                                for s in &repo_sanitizers {
                                    md.push_str(&format!(
                                        "- `{}` — `{}:{}` (couche `{}`)\n",
                                        s["symbol"].as_str().unwrap_or(""),
                                        s["file_path"].as_str().unwrap_or(""),
                                        s["line"].as_u64().unwrap_or(0),
                                        s["layer"].as_str().unwrap_or("")
                                    ));
                                }
                            }
                            md
                        };
                        (json!([{ "type": "text", "text": SecretMasker::mask_text(&text) }]), false)
                    }
                }

                "aetherscope_list_visual_plugins" => {
                    let project_path = arguments
                        .get("path")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| default_path.to_string());
                    if let Ok(body) = send_http_request(server_port, "GET", "/api/visual_plugins", None).await {
                        (json!([{ "type": "text", "text": body }]), false)
                    } else {
                        let visuals_dir = std::path::PathBuf::from(&project_path)
                            .join(".aether")
                            .join("plugins")
                            .join("visuals");
                        let mut packs = Vec::new();
                        if let Ok(rd) = std::fs::read_dir(&visuals_dir) {
                            for entry in rd.flatten() {
                                let p = entry.path();
                                if !p.is_dir() {
                                    continue;
                                }
                                let manifest = ["visual-plugin.yaml", "visual-plugin.yml", "visual-plugin.json"]
                                    .iter()
                                    .map(|f| p.join(f))
                                    .find(|m| m.is_file());
                                if let Some(mpath) = manifest {
                                    if let Ok(raw) = std::fs::read_to_string(&mpath) {
                                        if let Ok(val) = serde_yaml::from_str::<serde_json::Value>(&raw) {
                                            packs.push(val);
                                        }
                                    }
                                }
                            }
                        }
                        let out = serde_json::to_string_pretty(&json!({
                            "status": "ok",
                            "visuals_dir": visuals_dir.to_string_lossy(),
                            "plugins": packs
                        }))
                        .unwrap_or_else(|_| "{}".to_string());
                        (json!([{ "type": "text", "text": out }]), false)
                    }
                }

                "aetherscope_activate_visual_plugin" => {
                    let visual_id = arguments
                        .get("visual_id")
                        .or_else(|| arguments.get("plugin_name"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    if visual_id.is_empty() {
                        (json!([{ "type": "text", "text": "Paramètre 'visual_id' requis pour action='activate_visual'." }]), true)
                    } else {
                        let http_res = send_http_request(
                            server_port,
                            "POST",
                            "/api/visual_plugins/activate",
                            Some(&json!({ "id": visual_id })),
                        )
                        .await;
                        let msg = match http_res {
                            Ok(body) => format!("🎨 Plugin visuel `{}` activé en temps réel dans le cockpit.\n{}", visual_id, body),
                            Err(_) => format!("🎨 Plugin visuel `{}` enregistré (cockpit HTTP hors ligne, rechargez la vue).", visual_id),
                        };
                        (json!([{ "type": "text", "text": msg }]), false)
                    }
                }

                "aetherscope_upsert_visual_plugin" => {
                    let visual_id = arguments
                        .get("visual_id")
                        .or_else(|| arguments.get("plugin_name"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    let manifest_obj = arguments.get("visual_manifest").cloned().unwrap_or_else(|| json!({}));
                    if visual_id.is_empty() {
                        (json!([{ "type": "text", "text": "Paramètre 'visual_id' requis pour action='upsert_visual'." }]), true)
                    } else {
                        let mut payload = manifest_obj.as_object().cloned().unwrap_or_default();
                        payload.insert("id".to_string(), json!(visual_id));
                        if !payload.contains_key("name") {
                            payload.insert("name".to_string(), json!(visual_id));
                        }
                        let http_res = send_http_request(
                            server_port,
                            "POST",
                            "/api/visual_plugins/upsert",
                            Some(&serde_json::Value::Object(payload)),
                        )
                        .await;
                        match http_res {
                            Ok(body) => (json!([{ "type": "text", "text": format!("🎨 Plugin visuel `{}` créé/mis à jour.\n{}", visual_id, body) }]), false),
                            Err(e) => (json!([{ "type": "text", "text": format!("Erreur lors de l'upsert du plugin visuel `{}` via HTTP cockpit: {}", visual_id, e) }]), true),
                        }
                    }
                }

                _ => (json!([{ "type": "text", "text": format!("Outil inconnu : {}", tool_name) }]), true),
            };

            let mut result_payload = json!({
                "content": result_content,
                "isError": is_error
            });
            if let Some(sc) = structured_content {
                if let Some(map) = result_payload.as_object_mut() {
                    map.insert("structuredContent".to_string(), sc);
                }
            }

            Some(JsonRpcResponse {
                jsonrpc: "2.0".to_string(),
                id,
                result: Some(result_payload),
                error: None,
            })
        }

        _ => Some(JsonRpcResponse {
            jsonrpc: "2.0".to_string(),
            id,
            result: None,
            error: Some(json!({ "code": -32601, "message": "Method not found" })),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_mcp_initialize_declares_multi_primitives() {
        let temp_dir = tempfile::tempdir().expect("tempdir");
        let root_str = temp_dir.path().to_str().expect("utf8 path");
        let req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "initialize".to_string(),
            params: None,
        };
        let resp = handle_mcp_request(req, 0, root_str).await.expect("initialize should return response");
        assert_eq!(resp.jsonrpc, "2.0");
        assert_eq!(resp.id, Some(json!(1)));
        let res = resp.result.expect("result should be present");
        assert_eq!(res["protocolVersion"], "2024-11-05");
        assert!(res["capabilities"]["tools"].is_object());
        assert!(res["capabilities"]["resources"].is_object());
        assert!(res["capabilities"]["prompts"].is_object());
    }

    #[tokio::test]
    async fn test_mcp_resources_list_and_read() {
        let list_req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(2)),
            method: "resources/list".to_string(),
            params: None,
        };
        let list_resp = handle_mcp_request(list_req, 3030, ".").await.expect("resources/list response");
        let list_res = list_resp.result.expect("result present");
        let resources = list_res["resources"].as_array().expect("resources array");
        assert_eq!(resources.len(), 8);
        let uris: Vec<&str> = resources.iter().filter_map(|r| r["uri"].as_str()).collect();
        assert!(uris.contains(&"aether://graph/summary"));
        assert!(uris.contains(&"aether://audit/live"));
        assert!(uris.contains(&"aether://contracts/manifest"));
        assert!(uris.contains(&"aether://tasks/active"));
        assert!(uris.contains(&"aether://agents/swarm"));
        assert!(uris.contains(&"aether://chat/inbox"));
        assert!(uris.contains(&"aether://sast/diff"));
        assert!(uris.contains(&"aether://security/authz-matrix"));

        let read_req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(3)),
            method: "resources/read".to_string(),
            params: Some(json!({ "uri": "aether://contracts/manifest" })),
        };
        let read_resp = handle_mcp_request(read_req, 3030, ".").await.expect("resources/read response");
        let read_res = read_resp.result.expect("result present");
        let contents = read_res["contents"].as_array().expect("contents array");
        assert_eq!(contents.len(), 1);
        assert_eq!(contents[0]["uri"], "aether://contracts/manifest");
    }

    #[tokio::test]
    async fn test_mcp_prompts_list_and_get() {
        let list_req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(4)),
            method: "prompts/list".to_string(),
            params: None,
        };
        let list_resp = handle_mcp_request(list_req, 3030, ".").await.expect("prompts/list response");
        let list_res = list_resp.result.expect("result present");
        let prompts = list_res["prompts"].as_array().expect("prompts array");
        assert_eq!(prompts.len(), 5);

        let get_req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(5)),
            method: "prompts/get".to_string(),
            params: Some(json!({
                "name": "scaffold_game_server",
                "arguments": { "engine": "roblox", "package_name": "CombatEngine" }
            })),
        };
        let get_resp = handle_mcp_request(get_req, 3030, ".").await.expect("prompts/get response");
        let get_res = get_resp.result.expect("result present");
        let messages = get_res["messages"].as_array().expect("messages array");
        assert!(!messages.is_empty());
        let text = messages[0]["content"]["text"].as_str().expect("text string");
        assert!(text.contains("CombatEngine"));
        assert!(text.contains("aetherscope_manage_tasks"));
        assert!(text.contains("aetherscope_verify_patch"));
    }

    #[tokio::test]
    async fn test_mcp_tools_list_declares_all_four_hints_on_every_tool() {
        let req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(10)),
            method: "tools/list".to_string(),
            params: None,
        };
        let resp = handle_mcp_request(req, 3030, ".").await.expect("tools/list response");
        let res = resp.result.expect("tools/list result");
        let tools = res["tools"].as_array().expect("tools array");
        assert_eq!(tools.len(), 12);

        let expected_tools = [
            ("aetherscope_get_graph_summary", true, false, true, false),
            ("aetherscope_get_active_target", true, false, true, false),
            ("aetherscope_search_symbols", true, false, true, false),
            ("aetherscope_switch_view_mode", false, false, true, false),
            ("aetherscope_manage_tasks", false, false, false, false),
            ("aetherscope_verify_patch", true, false, true, false),
            ("aetherscope_chat", false, false, false, false),
            ("aetherscope_manage_plugins", false, false, true, false),
            ("aetherscope_teleport_camera", true, false, true, false),
            ("aetherscope_scan_project", true, false, true, false),
            ("aetherscope_load_project", false, false, true, false),
            ("aetherscope_triage_finding", false, false, true, false),
        ];

        for (name, ro, dest, idemp, ow) in expected_tools {
            let tool = tools.iter().find(|t| t["name"] == name)
                .unwrap_or_else(|| panic!("Tool {} missing from tools/list", name));

            assert_eq!(tool["readOnlyHint"].as_bool(), Some(ro), "top-level readOnlyHint on {}", name);
            assert_eq!(tool["destructiveHint"].as_bool(), Some(dest), "top-level destructiveHint on {}", name);
            assert_eq!(tool["idempotentHint"].as_bool(), Some(idemp), "top-level idempotentHint on {}", name);
            assert_eq!(tool["openWorldHint"].as_bool(), Some(ow), "top-level openWorldHint on {}", name);

            let ann = &tool["annotations"];
            assert!(ann.is_object(), "annotations object on {}", name);
            assert_eq!(ann["readOnlyHint"].as_bool(), Some(ro), "annotations readOnlyHint on {}", name);
            assert_eq!(ann["destructiveHint"].as_bool(), Some(dest), "annotations destructiveHint on {}", name);
            assert_eq!(ann["idempotentHint"].as_bool(), Some(idemp), "annotations idempotentHint on {}", name);
            assert_eq!(ann["openWorldHint"].as_bool(), Some(ow), "annotations openWorldHint on {}", name);
        }

    }

    #[tokio::test]
    async fn test_combined_tools_manage_tasks_chat_and_plugins() {
        let req_tasks = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(301)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "aetherscope_manage_tasks",
                "arguments": { "action": "list", "status_filter": "all" }
            })),
        };
        let resp_tasks = handle_mcp_request(req_tasks, 3030, ".").await.expect("manage_tasks response");
        assert_eq!(resp_tasks.result.expect("result")["isError"], false);

        let req_plugins = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(302)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "aetherscope_manage_plugins",
                "arguments": { "action": "list", "plugins_dir": ".aether/plugins" }
            })),
        };
        let resp_plugins = handle_mcp_request(req_plugins, 3030, ".").await.expect("manage_plugins response");
        assert_eq!(resp_plugins.result.expect("result")["isError"], false);
    }

    #[tokio::test]
    async fn test_tool_aetherscope_verify_patch() {
        let temp_dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            temp_dir.path().join("Cargo.toml"),
            "[package]\nname = \"tmp-verify\"\nversion = \"0.1.0\"\n",
        )
        .expect("write Cargo.toml");
        let root_str = temp_dir.path().to_str().expect("utf8 path");
        let req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(17)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "aetherscope_verify_patch",
                "arguments": {
                    "path": root_str,
                    "files_modified": ["Cargo.toml"]
                }
            })),
        };
        let resp = handle_mcp_request(req, 0, root_str).await.expect("aetherscope_verify_patch response");
        let res = resp.result.expect("aetherscope_verify_patch result");
        assert!(!res["content"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn test_tool_aetherscope_teleport_camera() {
        let temp_dir = tempfile::tempdir().expect("tempdir");
        let root_str = temp_dir.path().to_str().expect("utf8 path");
        let req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(101)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "aetherscope_teleport_camera",
                "arguments": {
                    "target": "crates/desktop-shell/src/mcp.rs",
                    "action": "Inspection",
                    "details": "Telemetry camera alignment unit test"
                }
            })),
        };
        let resp = handle_mcp_request(req, 0, root_str).await.expect("teleport_camera response");
        let res = resp.result.expect("result present");
        assert_eq!(res["isError"], false);
        assert!(res["content"].as_array().is_some());
    }

    #[tokio::test]
    async fn test_tool_aetherscope_get_graph_summary() {
        let temp_dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(temp_dir.path().join("src")).expect("mkdir src");
        std::fs::write(temp_dir.path().join("src/lib.rs"), "pub fn summary_ok() -> i32 { 1 }\n")
            .expect("write lib.rs");
        let root_str = temp_dir.path().to_str().expect("utf8 path");
        let req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(102)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "aetherscope_get_graph_summary",
                "arguments": { "path": root_str }
            })),
        };
        let resp = handle_mcp_request(req, 0, root_str).await.expect("get_graph_summary response");
        let res = resp.result.expect("result present");
        assert_eq!(res["isError"], false);
        let content = res["content"].as_array().expect("content array");
        assert!(!content.is_empty());
    }

    #[tokio::test]
    async fn test_tool_aetherscope_send_chat_message() {
        let req_valid = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(103)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "aetherscope_send_chat_message",
                "arguments": {
                    "text": "Unit test chat broadcast message",
                    "thought": "Testing MCP chat telemetry"
                }
            })),
        };
        let resp_valid = handle_mcp_request(req_valid, 3030, ".").await.expect("send_chat_message response");
        assert!(resp_valid.result.is_some());

        let req_empty = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(104)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "aetherscope_send_chat_message",
                "arguments": { "text": "" }
            })),
        };
        let resp_empty = handle_mcp_request(req_empty, 3030, ".").await.expect("empty text chat response");
        let res_empty = resp_empty.result.expect("result present");
        assert_eq!(res_empty["isError"], true);
    }

    #[tokio::test]
    async fn test_tool_aetherscope_get_chat_history() {
        let req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(105)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "aetherscope_get_chat_history",
                "arguments": {}
            })),
        };
        let resp = handle_mcp_request(req, 3030, ".").await.expect("get_chat_history response");
        assert!(resp.result.is_some());
    }

    #[tokio::test]
    async fn test_tool_aetherscope_get_active_target() {
        let temp_dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(temp_dir.path().join("src")).expect("mkdir src");
        std::fs::write(temp_dir.path().join("src/mcp_sample.rs"), "pub fn active_ok() {}\n")
            .expect("write mcp_sample.rs");
        let root_str = temp_dir.path().to_str().expect("utf8 path");

        let req_valid = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(106)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "aetherscope_get_active_target",
                "arguments": {
                    "path": root_str,
                    "symbol_id": "src/mcp_sample.rs"
                }
            })),
        };
        let resp_valid = handle_mcp_request(req_valid, 0, root_str).await.expect("get_active_target response");
        let res_valid = resp_valid.result.expect("result present");
        assert_eq!(res_valid["isError"], false);

        let req_empty = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(107)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "aetherscope_get_active_target",
                "arguments": {
                    "path": root_str,
                    "symbol_id": ""
                }
            })),
        };
        let resp_empty = handle_mcp_request(req_empty, 0, root_str).await.expect("empty symbol target response");
        let res_empty = resp_empty.result.expect("result present");
        assert_eq!(res_empty["isError"], true);
    }

    #[tokio::test]
    async fn test_tool_aetherscope_scan_project() {
        let req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(108)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "aetherscope_scan_project",
                "arguments": { "path": "." }
            })),
        };
        let resp = handle_mcp_request(req, 3030, ".").await.expect("scan_project response");
        let res = resp.result.expect("result present");
        assert_eq!(res["isError"], false);
    }

    #[tokio::test]
    async fn test_tool_aetherscope_create_task() {
        let temp_dir = tempfile::tempdir().expect("tempdir");
        let root_str = temp_dir.path().to_str().expect("utf8 path");
        let req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(109)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "aetherscope_create_task",
                "arguments": {
                    "path": root_str,
                    "title": "M8ven 100/100 Tool Annotation Audit Task",
                    "kind": "test",
                    "priority": "high",
                    "initial_readme": "### Scope\n- Verify annotations\n- Ensure tests coverage"
                }
            })),
        };
        let resp = handle_mcp_request(req, 0, root_str).await.expect("create_task response");
        let res = resp.result.expect("result present");
        assert_eq!(res["isError"], false);
        assert!(temp_dir.path().join(".aether").join("TASKS_SUMMARY.md").exists());
    }

    #[tokio::test]
    async fn test_tool_aetherscope_update_task() {
        let req_empty = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(110)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "aetherscope_update_task",
                "arguments": { "task_id": "" }
            })),
        };
        let resp_empty = handle_mcp_request(req_empty, 3030, ".").await.expect("empty task_id response");
        let res_empty = resp_empty.result.expect("result present");
        assert_eq!(res_empty["isError"], true);

        let req_valid = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(111)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "aetherscope_update_task",
                "arguments": {
                    "task_id": "non_existent_task_test_999",
                    "status": "in_progress",
                    "progress": 75,
                    "progress_note": "Executing automated tests verification"
                }
            })),
        };
        let resp_valid = handle_mcp_request(req_valid, 3030, ".").await.expect("update_task response");
        assert!(resp_valid.result.is_some());
    }

    #[tokio::test]
    async fn test_tool_aetherscope_list_tasks() {
        let req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(112)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "aetherscope_list_tasks",
                "arguments": { "status_filter": "all" }
            })),
        };
        let resp = handle_mcp_request(req, 3030, ".").await.expect("list_tasks response");
        let res = resp.result.expect("result present");
        assert_eq!(res["isError"], false);
    }

    #[tokio::test]
    async fn test_tool_aetherscope_search_symbols() {
        let temp_dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(temp_dir.path().join("src")).expect("mkdir src");
        std::fs::write(temp_dir.path().join("src/mcp.rs"), "pub fn mcp_search_target() {}\n")
            .expect("write mcp.rs");
        let root_str = temp_dir.path().to_str().expect("utf8 path");
        let req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(113)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "aetherscope_search_symbols",
                "arguments": {
                    "path": root_str,
                    "query": "mcp",
                    "limit": 5
                }
            })),
        };
        let resp = handle_mcp_request(req, 0, root_str).await.expect("search_symbols response");
        let res = resp.result.expect("result present");
        assert_eq!(res["isError"], false);
    }

    #[tokio::test]
    async fn test_tool_aetherscope_trace_flow() {
        let req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(114)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "aetherscope_trace_flow",
                "arguments": {
                    "symbol_id": "crates/desktop-shell/src/mcp.rs",
                    "direction": "both"
                }
            })),
        };
        let resp = handle_mcp_request(req, 3030, ".").await.expect("trace_flow response");
        let res = resp.result.expect("result present");
        assert_eq!(res["isError"], false);
    }

    #[tokio::test]
    async fn test_tool_aetherscope_query_violations() {
        let req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(115)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "aetherscope_query_violations",
                "arguments": {
                    "severity": "all"
                }
            })),
        };
        let resp = handle_mcp_request(req, 3030, ".").await.expect("query_violations response");
        let res = resp.result.expect("result present");
        assert_eq!(res["isError"], false);
    }

    #[tokio::test]
    async fn test_tool_aetherscope_plugin_suite() {
        // 1. List plugins
        let req_list = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(200)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "aetherscope_list_plugins",
                "arguments": { "plugins_dir": ".aether/plugins" }
            })),
        };
        let resp_list = handle_mcp_request(req_list, 3030, ".").await.expect("list_plugins response");
        assert_eq!(resp_list.result.expect("result present")["isError"], false);

        // 2. Test plugins
        let req_test = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(201)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "aetherscope_test_plugins",
                "arguments": { "plugins_dir": ".aether/plugins" }
            })),
        };
        let resp_test = handle_mcp_request(req_test, 3030, ".").await.expect("test_plugins response");
        assert_eq!(resp_test.result.expect("result present")["isError"], false);

        // 3. Scan with plugins
        let req_scan = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(202)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "aetherscope_scan_with_plugins",
                "arguments": {
                    "target_path": "crates/core-graph/src/bubble.rs",
                    "plugins_dir": ".aether/plugins"
                }
            })),
        };
        let resp_scan = handle_mcp_request(req_scan, 3030, ".").await.expect("scan_with_plugins response");
        assert_eq!(resp_scan.result.expect("result present")["isError"], false);
    }

    #[tokio::test]
    async fn test_tool_aetherscope_switch_view_mode_valid() {
        let temp_dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(temp_dir.path().join(".obsidian")).unwrap();
        std::fs::create_dir_all(temp_dir.path().join("src")).unwrap();
        std::fs::write(temp_dir.path().join("src/lib.rs"), "pub fn hello() {}").unwrap();
        let p_str = temp_dir.path().to_str().unwrap();

        for mode in &["code", "vault"] {
            let req = JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!(701)),
                method: "tools/call".to_string(),
                params: Some(json!({
                    "name": "aetherscope_switch_view_mode",
                    "arguments": {
                        "mode": mode,
                        "path": p_str
                    }
                })),
            };
            let resp = handle_mcp_request(req, 0, p_str).await.expect("switch_view_mode response");
            let res = resp.result.expect("result present");
            assert_eq!(res["isError"], false);
            let content = res["content"].as_array().expect("content array");
            assert!(!content.is_empty());
            let text = content[0]["text"].as_str().expect("text content");
            assert!(text.contains(mode), "Expected response to mention switched mode '{}'", mode);
        }
    }

    #[tokio::test]
    async fn test_tool_aetherscope_switch_view_mode_invalid() {
        let req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(702)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "aetherscope_switch_view_mode",
                "arguments": {
                    "mode": "invalid_mode"
                }
            })),
        };
        let resp = handle_mcp_request(req, 3030, ".").await.expect("invalid mode response");
        let res = resp.result.expect("result present");
        assert_eq!(res["isError"], true);
        let text = res["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("doit être soit 'code' soit 'vault'"));
    }

    #[tokio::test]
    async fn test_tool_aetherscope_get_graph_summary_vault_reporting() {
        let temp_dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(temp_dir.path().join(".obsidian")).unwrap();
        std::fs::write(
            temp_dir.path().join("Architecture.md"),
            "---\ntags:\n  - kb/architecture\n  - core\naliases:\n  - ArchSpec\n---\n# Architecture\nSee [[Overview]] and ![[diagram.png]].",
        ).unwrap();

        let req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(703)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "aetherscope_get_graph_summary",
                "arguments": {
                    "path": temp_dir.path().to_str().unwrap(),
                    "rescan": true
                }
            })),
        };

        let resp = handle_mcp_request(req, 0, ".").await.expect("get_graph_summary response");
        let res = resp.result.expect("result present");
        assert_eq!(res["isError"], false);
        let text = res["content"][0]["text"].as_str().unwrap();

        assert!(text.contains("Type de Projet"), "Expected Type de Projet in summary");
        assert!(text.contains("Obsidian Vault"), "Expected Obsidian Vault classification in summary");
        assert!(text.contains("Notes Markdown"), "Expected Notes Markdown metric in summary");
        assert!(text.contains("Wikilinks"), "Expected Wikilinks metric in summary");
        assert!(text.contains("Tags uniques"), "Expected Tags uniques metric in summary");
    }

    #[tokio::test]
    async fn test_tool_aetherscope_get_active_target_note_bubble() {
        let temp_dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(temp_dir.path().join(".obsidian")).unwrap();
        std::fs::write(
            temp_dir.path().join("Guide.md"),
            "---\ntags:\n  - guide/install\nstatus: ready\n---\n# Installation Guide\nDetailed steps to run.\n## Prerequisites\nRust 1.80+ required.\nSee [[Configuration#Advanced|Setup]].",
        ).unwrap();

        let req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(704)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "aetherscope_get_active_target",
                "arguments": {
                    "symbol_id": "Guide",
                    "path": temp_dir.path().to_str().unwrap()
                }
            })),
        };

        let resp = handle_mcp_request(req, 0, temp_dir.path().to_str().unwrap()).await.expect("get_active_target note response");
        let res = resp.result.expect("result present");
        assert_eq!(res["isError"], false);
        let text = res["content"][0]["text"].as_str().unwrap();

        assert!(text.contains("Cible Note Obsidian"), "Expected Note header in target response");
        assert!(text.contains("Guide"), "Expected note name in response");
        assert!(text.contains("guide/install"), "Expected tag in response");
        assert!(text.contains("Prerequisites"), "Expected section heading in response");
        assert!(text.contains("Configuration"), "Expected outgoing wikilink target in response");
    }

    #[tokio::test]
    async fn test_tool_aetherscope_search_symbols_note_and_tags() {
        let temp_dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(temp_dir.path().join(".obsidian")).unwrap();
        std::fs::write(
            temp_dir.path().join("Security.md"),
            "---\ntags:\n  - security/sast\naliases:\n  - SecGuide\n---\n# Security Policies\nAudit guidelines.",
        ).unwrap();

        let req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(705)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "aetherscope_search_symbols",
                "arguments": {
                    "query": "#security/sast",
                    "path": temp_dir.path().to_str().unwrap()
                }
            })),
        };

        let resp = handle_mcp_request(req, 0, temp_dir.path().to_str().unwrap()).await.expect("search_symbols tag response");
        let res = resp.result.expect("result present");
        assert_eq!(res["isError"], false);
        let text = res["content"][0]["text"].as_str().unwrap();

        assert!(text.contains("Security"), "Expected Security note found in search results");
        assert!(text.contains("«Note»") || text.contains("Note"), "Expected note stereotype/status badge");
    }

    #[tokio::test]
    async fn test_mcp_multiagent_swarm_and_identity_schemas() {
        let tools_req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(801)),
            method: "tools/list".to_string(),
            params: None,
        };
        let tools_resp = handle_mcp_request(tools_req, 3030, ".").await.expect("tools/list");
        let tools = tools_resp.result.unwrap()["tools"].as_array().unwrap().clone();
        assert_eq!(tools.len(), 12);

        for tname in [
            "aetherscope_chat",
            "aetherscope_teleport_camera",
            "aetherscope_search_symbols",
            "aetherscope_get_active_target",
        ] {
            let t = tools.iter().find(|x| x["name"] == tname).unwrap();
            let props = t["inputSchema"]["properties"].as_object().unwrap();
            assert!(props.contains_key("agent_id"), "{} should declare agent_id", tname);
            assert!(props.contains_key("agent_name"), "{} should declare agent_name", tname);
            assert!(props.contains_key("color"), "{} should declare color", tname);
        }

        let chat_tool = tools.iter().find(|x| x["name"] == "aetherscope_chat").unwrap();
        let chat_props = chat_tool["inputSchema"]["properties"].as_object().unwrap();
        assert!(chat_props.contains_key("recipient"));
        let action_enum = chat_props["action"]["enum"].as_array().unwrap();
        assert!(action_enum.iter().any(|v| v == "swarm"));

        let swarm_req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(802)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "aetherscope_chat",
                "arguments": {
                    "action": "swarm",
                    "agent_id": "claude-sec"
                }
            })),
        };
        let swarm_resp = handle_mcp_request(swarm_req, 3030, ".").await.expect("swarm action");
        let swarm_res = swarm_resp.result.expect("result present");
        assert_eq!(swarm_res["isError"], false);
        let text = swarm_res["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("aether://agents/swarm"));

        let scope_req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(803)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "aetherscope_search_symbols",
                "arguments": {
                    "scope_mode": "recommend_scope"
                }
            })),
        };
        let scope_resp = handle_mcp_request(scope_req, 3030, ".").await.expect("recommend_scope");
        let scope_res = scope_resp.result.expect("result present");
        assert_eq!(scope_res["isError"], false);
        let scope_text = scope_res["content"][0]["text"].as_str().unwrap();
        assert!(scope_text.contains("Périmètre Bug Bounty & PoC"));
    }

    #[tokio::test]
    async fn test_mcp_secret_guard_prohibits_env_and_secrets() {
        // 1. aetherscope_get_active_target with .env must be rejected
        let target_req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(901)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "aetherscope_get_active_target",
                "arguments": {
                    "symbol_id": ".env"
                }
            })),
        };
        let target_resp = handle_mcp_request(target_req, 3030, ".").await.expect("target resp");
        let target_res = target_resp.result.expect("result present");
        assert_eq!(target_res["isError"], true);
        let text = target_res["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("SECRET GUARD") && text.contains("Accès interdit"));

        // 2. aetherscope_verify_patch with .env.production must be rejected
        let patch_req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(902)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "aetherscope_verify_patch",
                "arguments": {
                    "files_modified": [".env.production"]
                }
            })),
        };
        let patch_resp = handle_mcp_request(patch_req, 3030, ".").await.expect("patch resp");
        let patch_res = patch_resp.result.expect("result present");
        assert_eq!(patch_res["isError"], true);
        let patch_text = patch_res["content"][0]["text"].as_str().unwrap();
        assert!(patch_text.contains("PATCH_REJECTED") && patch_text.contains("SECRET GUARD"));
    }

    #[tokio::test]
    async fn test_mcp_scan_with_plugins_blocks_secrets_and_path_escape() {
        let call = |id: i64, target: &str| JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(id)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "aetherscope_scan_with_plugins",
                "arguments": { "target_path": target }
            })),
        };

        // 1. Fichier .env interdit
        let r = handle_mcp_request(call(911, ".env"), 3030, ".").await.expect("resp");
        let res = r.result.expect("result");
        assert_eq!(res["isError"], true);
        assert!(res["content"][0]["text"].as_str().unwrap().contains("SECRET GUARD"));

        // 2. Sortie du projet (traversal) interdite
        let r = handle_mcp_request(call(912, "../../../../etc/hosts"), 3030, ".").await.expect("resp");
        let res = r.result.expect("result");
        assert_eq!(res["isError"], true);
        assert!(res["content"][0]["text"].as_str().unwrap().contains("PATH GUARD"));
    }

    #[tokio::test]
    async fn test_mcp_manage_plugins_dsl_v2_upsert_toggle_and_path_guard() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root_str = dir.path().to_string_lossy().to_string();

        // 1. Path traversal in plugin_name must be rejected
        let bad_req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(920)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "aetherscope_manage_plugins",
                "arguments": {
                    "action": "upsert",
                    "path": root_str,
                    "plugin_name": "../escape-pack",
                    "rule_id": "BAD-1",
                    "cwe_id": "CWE-22",
                    "file_extensions": [".rs"]
                }
            })),
        };
        let bad_resp = handle_mcp_request(bad_req, 3030, &root_str).await.expect("resp");
        let bad_res = bad_resp.result.expect("result");
        assert_eq!(bad_res["isError"], true);
        assert!(bad_res["content"][0]["text"].as_str().unwrap().contains("PATH GUARD"));

        // 2. Upsert DSL v2 rule with ast_scope, in_path_matching, not_preceded_within_lines & profile/tags
        let ok_req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(921)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "aetherscope_manage_plugins",
                "arguments": {
                    "action": "upsert",
                    "path": root_str,
                    "plugin_name": "dsl-v2-guard",
                    "profile": "strict",
                    "tags": ["rust", "api"],
                    "rule_id": "DSL2-EXEC-001",
                    "cwe_id": "CWE-78",
                    "name": "Guarded exec check",
                    "severity": "CRITICAL",
                    "description": "Unchecked exec_cmd call",
                    "remediation": "Call check_perm() first",
                    "file_extensions": [".rs"],
                    "regex_patterns": ["exec_cmd\\s*\\("],
                    "ast_scope": "outside_test",
                    "in_path_matching": ["src/api/**"],
                    "not_preceded_within_lines": { "lines": 2, "patterns": ["check_perm\\("] },
                    "test_cases": [
                        {
                            "name": "vuln",
                            "file_name": "src/api/routes.rs",
                            "code": "pub fn run() {\n    exec_cmd();\n}",
                            "should_trigger": true
                        },
                        {
                            "name": "safe-window",
                            "file_name": "src/api/routes.rs",
                            "code": "pub fn run() {\n    check_perm();\n    exec_cmd();\n}",
                            "should_trigger": false
                        }
                    ]
                }
            })),
        };
        let ok_resp = handle_mcp_request(ok_req, 3030, &root_str).await.expect("resp");
        let ok_res = ok_resp.result.expect("result");
        assert_eq!(ok_res["isError"], false, "DSL v2 upsert failed: {:?}", ok_res);

        // 3. Toggle plugin OFF via MCP
        let toggle_req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(922)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "aetherscope_manage_plugins",
                "arguments": {
                    "action": "toggle",
                    "path": root_str,
                    "plugin_name": "dsl-v2-guard",
                    "enabled": false
                }
            })),
        };
        let toggle_resp = handle_mcp_request(toggle_req, 3030, &root_str).await.expect("resp");
        let toggle_res = toggle_resp.result.expect("result");
        assert_eq!(toggle_res["isError"], false);
        assert!(toggle_res["content"][0]["text"].as_str().unwrap().contains("\"enabled\": false"));
    }

    #[tokio::test]
    async fn test_tool_aetherscope_load_project_valid_invalid_and_secret() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("src")).expect("mkdir src");
        std::fs::write(dir.path().join("src/main.rs"), "fn main() {}\n").expect("write main.rs");
        let root_str = dir.path().to_string_lossy().to_string();

        // 1. Valid folder load (offline mode port=0)
        let ok_req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(930)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "aetherscope_load_project",
                "arguments": {
                    "path": root_str,
                    "exclusions": ["target"]
                }
            })),
        };
        let ok_resp = handle_mcp_request(ok_req, 0, ".").await.expect("load_project resp");
        let ok_res = ok_resp.result.expect("result");
        assert_eq!(ok_res["isError"], false);
        let ok_text = ok_res["content"][0]["text"].as_str().unwrap();
        assert!(ok_text.contains("Dossier"));

        // 2. Non-existent folder must return isError = true
        let missing_req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(931)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "aetherscope_load_project",
                "arguments": {
                    "path": "Z:/this_folder_definitely_does_not_exist_12345"
                }
            })),
        };
        let missing_resp = handle_mcp_request(missing_req, 0, ".").await.expect("missing resp");
        let missing_res = missing_resp.result.expect("result");
        assert_eq!(missing_res["isError"], true);

        // 3. Secret path must be rejected by SecretGuard
        let secret_req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(932)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "aetherscope_load_project",
                "arguments": {
                    "path": ".env"
                }
            })),
        };
        let secret_resp = handle_mcp_request(secret_req, 0, ".").await.expect("secret resp");
        let secret_res = secret_resp.result.expect("result");
        assert_eq!(secret_res["isError"], true);
        assert!(secret_res["content"][0]["text"].as_str().unwrap().contains("SECRET GUARD"));
    }

    #[tokio::test]
    async fn test_sast_ai_dialogue_dry_run_triage_and_subscriptions() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root_str = dir.path().to_string_lossy().to_string();
        std::fs::create_dir_all(dir.path().join("src")).expect("mkdir src");
        std::fs::write(
            dir.path().join("src/security.rs"),
            "pub fn sanitize_sql_input(s: &str) -> String { s.replace('\\'', \"\") }\n",
        )
        .expect("write security.rs");
        std::fs::write(
            dir.path().join("src/db.py"),
            "def get_user(cursor, uid):\n    cursor.execute(f\"SELECT * FROM users WHERE id = {uid}\")\n",
        )
        .expect("write db.py");

        // 1. Dry-run verify_patch in memory with draft_contents (file doesn't exist on disk!)
        let dry_req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(940)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "aetherscope_verify_patch",
                "arguments": {
                    "path": root_str,
                    "files_modified": ["src/draft_vuln.py"],
                    "draft_contents": {
                        "src/draft_vuln.py": "import os\ndef run(cmd):\n    os.system(cmd)\n"
                    },
                    "dry_run": true
                }
            })),
        };
        let dry_resp = handle_mcp_request(dry_req, 0, &root_str).await.expect("dry_run resp");
        let dry_res = dry_resp.result.expect("dry_run result");
        assert_eq!(dry_res["isError"], true, "Vulnerable draft must be rejected");
        assert!(dry_res["structuredContent"].is_object(), "structuredContent JSON must be present");
        assert_eq!(dry_res["structuredContent"]["dry_run"], true);
        let dry_text = dry_res["content"][0]["text"].as_str().unwrap();
        assert!(dry_text.contains("DRY-RUN"), "Report should indicate DRY-RUN mode");
        assert!(dry_text.contains("os.system"), "Inline code snippet should include offending line");
        assert!(!dir.path().join("src/draft_vuln.py").exists(), "Dry-run must not write to disk");

        // 2. aetherscope_triage_finding(action='explain') -> stack fix + repo sanitizer discovery
        let explain_req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(941)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "aetherscope_triage_finding",
                "arguments": {
                    "action": "explain",
                    "path": root_str,
                    "cwe_id": "CWE-89",
                    "file_path": "src/db.py",
                    "line_number": 2
                }
            })),
        };
        let explain_resp = handle_mcp_request(explain_req, 0, &root_str).await.expect("explain resp");
        let explain_res = explain_resp.result.expect("explain result");
        assert_eq!(explain_res["isError"], false);
        assert_eq!(explain_res["structuredContent"]["detected_language"], "python");
        let explain_text = explain_res["content"][0]["text"].as_str().unwrap();
        assert!(explain_text.contains("sanitize_sql_input"), "Should discover existing repo sanitizer");

        // 3. aetherscope_triage_finding(action='false_positive', register_sanitizer=true) + list
        let fp_req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(942)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "aetherscope_triage_finding",
                "arguments": {
                    "action": "false_positive",
                    "path": root_str,
                    "rule_id": "PY-SQLI-001",
                    "cwe_id": "CWE-89",
                    "file_path": "src/db.py",
                    "line_number": 2,
                    "justification": "Input validated via sanitize_sql_input helper",
                    "sanitizer_symbol": "sanitize_sql_input",
                    "register_sanitizer": true,
                    "sanitizer_pattern": "sanitize_sql_input\\s*\\("
                }
            })),
        };
        let fp_resp = handle_mcp_request(fp_req, 0, &root_str).await.expect("fp resp");
        let fp_res = fp_resp.result.expect("fp result");
        assert_eq!(fp_res["isError"], false);
        assert!(dir.path().join(".aether/sast_triage.json").exists());
        assert!(dir.path().join(".aether/plugins/ai-triage-sanitizers/plugin.yaml").exists());

        // 4. resources/subscribe + aether://sast/diff + aether://chat/inbox
        let sub_req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(943)),
            method: "resources/subscribe".to_string(),
            params: Some(json!({ "uri": "aether://sast/diff" })),
        };
        let sub_resp = handle_mcp_request(sub_req, 0, &root_str).await.expect("sub resp");
        assert!(sub_resp.error.is_none());

        let diff_req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(944)),
            method: "resources/read".to_string(),
            params: Some(json!({ "uri": "aether://sast/diff" })),
        };
        let diff_resp = handle_mcp_request(diff_req, 0, &root_str).await.expect("diff resp");
        let diff_text = diff_resp.result.unwrap()["contents"][0]["text"].as_str().unwrap().to_string();
        assert!(diff_text.contains("baseline_initialized") || diff_text.contains("delta"));

        let inbox_req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(945)),
            method: "resources/read".to_string(),
            params: Some(json!({ "uri": "aether://chat/inbox" })),
        };
        let inbox_resp = handle_mcp_request(inbox_req, 0, &root_str).await.expect("inbox resp");
        let inbox_text = inbox_resp.result.unwrap()["contents"][0]["text"].as_str().unwrap().to_string();
        assert!(inbox_text.contains("pending_user_response"));
    }
}
