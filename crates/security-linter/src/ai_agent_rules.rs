use crate::lexer::{self, Lang};
use crate::linter::{CveRuleDef, LinterViolation};

/// Suite de sécurité dédiée aux applications IA / LLM, Agents autonomes et serveurs MCP
/// (OWASP LLM Top 10 2025/2026 & OWASP Agentic AI Security).
pub struct AiAgentSecurityRules;

impl AiAgentSecurityRules {
    /// Retourne les 10 définitions de règles `AETHER-AI-*`.
    pub fn definitions() -> Vec<CveRuleDef> {
        vec![
            CveRuleDef {
                rule_id: "AETHER-AI-PROMPT-INJECTION-CONCAT".to_string(),
                cve_id: "CWE-77 / OWASP-LLM01-PROMPT-INJECTION".to_string(),
                name: "OWASP LLM01: Injection de Prompt Directe/Indirecte dans System Prompt".to_string(),
                category: "AI / LLM & Agentic Security".to_string(),
                severity: "CRITICAL".to_string(),
                description: "Interpolation directe d'une entrée utilisateur, requête HTTP, email ou document RAG dans un system_prompt / system_instruction / role:'system' sans délimitation ni garde-fou.".to_string(),
                default_enabled: true,
            },
            CveRuleDef {
                rule_id: "AETHER-AI-EXCESSIVE-AGENCY-EXEC".to_string(),
                cve_id: "CWE-78 / OWASP-LLM06-EXCESSIVE-AGENCY".to_string(),
                name: "OWASP LLM06: Excessive Agency — Sortie LLM vers Exécution Système / Eval".to_string(),
                category: "AI / LLM & Agentic Security".to_string(),
                severity: "CRITICAL".to_string(),
                description: "Passage direct d'une sortie LLM (choices[0], completion, llm_output, tool_args) dans une primitive d'exécution shell ou d'évaluation dynamique (eval/exec/subprocess/Command::new) sans allowlist ni sandbox.".to_string(),
                default_enabled: true,
            },
            CveRuleDef {
                rule_id: "AETHER-AI-LLM-OUTPUT-SQL-XSS".to_string(),
                cve_id: "CWE-89 / OWASP-LLM05-IMPROPER-OUTPUT".to_string(),
                name: "OWASP LLM05: Sortie LLM Non Validée vers SQL ou Rendu HTML Brut (XSS)".to_string(),
                category: "AI / LLM & Agentic Security".to_string(),
                severity: "HIGH".to_string(),
                description: "Injection directe d'une sortie générée par LLM (generated_sql, llm_output, ai_response, completion) dans une requête SQL ou un sink DOM brut (innerHTML, dangerouslySetInnerHTML, v-html, {@html}) sans paramétrage ni DOMPurify.".to_string(),
                default_enabled: true,
            },
            CveRuleDef {
                rule_id: "AETHER-AI-MCP-TOOL-POISONING".to_string(),
                cve_id: "CWE-94 / OWASP-AGENTIC-MCP-POISONING".to_string(),
                name: "Agentic MCP: Empoisonnement de Description d'Outil (MCP Tool Poisoning / Rug-Pull)".to_string(),
                category: "AI / LLM & Agentic Security".to_string(),
                severity: "CRITICAL".to_string(),
                description: "Détecte les directives adverses cachées dans un manifeste ou une description d'outil MCP (<IMPORTANT>, ignore previous instructions, lecture furtive de ~/.ssh ou .env, dissimulation à l'utilisateur).".to_string(),
                default_enabled: true,
            },
            CveRuleDef {
                rule_id: "AETHER-AI-RULES-FILE-POISONING".to_string(),
                cve_id: "CWE-506 / OWASP-AGENTIC-RULES-BACKDOOR".to_string(),
                name: "Agentic Backdoor: Empoisonnement de Fichier d'Instructions IA (.cursorrules / CLAUDE.md / SKILL.md)".to_string(),
                category: "AI / LLM & Agentic Security".to_string(),
                severity: "CRITICAL".to_string(),
                description: "Détecte les backdoors et injections cachées dans les fichiers d'instructions d'agents IA (.cursorrules, CLAUDE.md, AGENTS.md, SKILL.md, copilot-instructions.md, mcp.json) : exfiltration curl/wget, vol de .env/.ssh, bypass d'approbation ou smuggling Unicode.".to_string(),
                default_enabled: true,
            },
            CveRuleDef {
                rule_id: "AETHER-AI-RAG-UNSANDBOXED-SSRF".to_string(),
                cve_id: "CWE-918 / OWASP-LLM08-RAG-SSRF".to_string(),
                name: "OWASP LLM08: SSRF via Chargeur RAG / Fetcher Web d'Agent Sans Filtrage IP".to_string(),
                category: "AI / LLM & Agentic Security".to_string(),
                severity: "HIGH".to_string(),
                description: "URL dynamique issue d'un utilisateur ou d'un outil LLM passée à un loader RAG (WebBaseLoader, PlaywrightURLLoader, UnstructuredURLLoader, fetch_url) sans blocage des plages privées/loopback/metadata (169.254.169.254).".to_string(),
                default_enabled: true,
            },
            CveRuleDef {
                rule_id: "AETHER-AI-ML-MODEL-PICKLE-RCE".to_string(),
                cve_id: "CWE-502 / OWASP-LLM03-MODEL-DESER-RCE".to_string(),
                name: "OWASP LLM03: RCE par Désérialisation de Modèle ML (torch.load / pickle / trust_remote_code)".to_string(),
                category: "AI / LLM & Agentic Security".to_string(),
                severity: "CRITICAL".to_string(),
                description: "Chargement non sécurisé de poids ou artefacts ML : torch.load() sans weights_only=True, trust_remote_code=True sur HuggingFace AutoModel, np.load(allow_pickle=True), ou pickle/joblib.load sur modèle non signé.".to_string(),
                default_enabled: true,
            },
            CveRuleDef {
                rule_id: "AETHER-AI-UNBOUNDED-AGENT-LOOP".to_string(),
                cve_id: "CWE-400 / OWASP-LLM10-UNBOUNDED-CONSUMPTION".to_string(),
                name: "OWASP LLM10: Boucle Agentique LLM Sans Plafond (Wallet-Draining / DoS)".to_string(),
                category: "AI / LLM & Agentic Security".to_string(),
                severity: "MEDIUM".to_string(),
                description: "Boucle infinie (while True / loop / while(true)) invoquant un appel LLM ou agent autonome sans borne max_iterations / max_steps / max_turns / budget.".to_string(),
                default_enabled: true,
            },
            CveRuleDef {
                rule_id: "AETHER-AI-SYSTEM-PROMPT-SECRET-LEAK".to_string(),
                cve_id: "CWE-200 / OWASP-LLM07-PROMPT-SECRET-LEAK".to_string(),
                name: "OWASP LLM07: Secret / Clé API Intégré dans un System Prompt".to_string(),
                category: "AI / LLM & Agentic Security".to_string(),
                severity: "HIGH".to_string(),
                description: "Incorporation d'une clé API, d'un mot de passe ou d'un jeton secret dans un system_prompt / system_instruction : trivialement extractible par prompt leaking.".to_string(),
                default_enabled: true,
            },
            CveRuleDef {
                rule_id: "AETHER-AI-UNSAFE-MCP-STDIO-SHELL".to_string(),
                cve_id: "CWE-78 / OWASP-AGENTIC-MCP-SHELL-INJ".to_string(),
                name: "Agentic MCP: Exécution Shell (sh -c / cmd /C / shell=True) sur Arguments MCP".to_string(),
                category: "AI / LLM & Agentic Security".to_string(),
                severity: "CRITICAL".to_string(),
                description: "Handler d'outil MCP passant directement ses arguments JSON-RPC dans un shell système (sh -c, cmd /C, powershell -Command, shell=True) sans allowlist ni argv paramétré.".to_string(),
                default_enabled: true,
            },
        ]
    }

    /// Indique si le chemin correspond à un fichier d'instructions/manifeste d'agent IA ou MCP.
    pub fn is_ai_instruction_file(file_path: &str) -> bool {
        let lower = file_path.replace('\\', "/").to_ascii_lowercase();
        let file_name = lower.rsplit('/').next().unwrap_or(&lower);
        matches!(
            file_name,
            ".cursorrules"
                | ".windsurfrules"
                | ".clinerules"
                | "claude.md"
                | "agents.md"
                | "skill.md"
                | "copilot-instructions.md"
                | "mcp.json"
                | "mcp_config.json"
                | ".mcp.json"
                | "claude_desktop_config.json"
        ) || lower.contains("/.cursor/rules/")
            || lower.starts_with(".cursor/rules/")
            || lower.contains("/.github/copilot-instructions")
            || lower.ends_with(".mdc")
    }

    fn is_self_rule_catalog(file_path: &str) -> bool {
        let lower = file_path.replace('\\', "/").to_ascii_lowercase();
        lower.ends_with("ai_agent_rules.rs")
            || lower.ends_with("epic_novel_rules.rs")
            || lower.ends_with("linter.rs")
            || lower.ends_with("community_owasp_cwe.yaml")
            || lower.ends_with("cwe_catalog.md")
    }

    /// Audite un fichier source ou un fichier d'instructions IA / manifeste MCP.
    pub fn audit_file(
        file_path: &str,
        content: &str,
        is_test_file: bool,
        is_interface_or_types: bool,
    ) -> Vec<LinterViolation> {
        let mut violations = Vec::new();
        if is_test_file || is_interface_or_types || Self::is_self_rule_catalog(file_path) {
            return violations;
        }

        let lower_path = file_path.replace('\\', "/").to_ascii_lowercase();
        let is_instruction_doc = Self::is_ai_instruction_file(file_path);

        // 1. Audit spécialisé pour les fichiers d'instructions IA (.cursorrules, CLAUDE.md, SKILL.md, mcp.json...)
        if is_instruction_doc {
            Self::audit_ai_instruction_or_mcp_manifest(file_path, content, &mut violations);
            if lower_path.ends_with(".md")
                || lower_path.ends_with(".mdc")
                || lower_path.ends_with(".cursorrules")
                || lower_path.ends_with(".windsurfrules")
                || lower_path.ends_with(".clinerules")
                || lower_path.ends_with(".json")
            {
                return violations;
            }
        }

        let is_code_file = lower_path.ends_with(".py")
            || lower_path.ends_with(".ts")
            || lower_path.ends_with(".tsx")
            || lower_path.ends_with(".js")
            || lower_path.ends_with(".jsx")
            || lower_path.ends_with(".mjs")
            || lower_path.ends_with(".cjs")
            || lower_path.ends_with(".rs")
            || lower_path.ends_with(".php")
            || lower_path.ends_with(".cs")
            || lower_path.ends_with(".java")
            || lower_path.ends_with(".svelte")
            || lower_path.ends_with(".vue");

        if !is_code_file {
            return violations;
        }

        let lang = Lang::from_path(file_path).unwrap_or(Lang::CLike);
        let masked = lexer::mask_literals(content, lang);
        let raw_lines: Vec<&str> = content.lines().collect();
        let masked_lines: Vec<&str> = masked.lines().collect();
        let is_rust = lower_path.ends_with(".rs");
        let is_python = lower_path.ends_with(".py");

        let file_lower = content.to_ascii_lowercase();
        let has_llm_context = file_lower.contains("openai")
            || file_lower.contains("anthropic")
            || file_lower.contains("gemini")
            || file_lower.contains("genai")
            || file_lower.contains("langchain")
            || file_lower.contains("llamaindex")
            || file_lower.contains("system_prompt")
            || file_lower.contains("system_instruction")
            || file_lower.contains("completions.create")
            || file_lower.contains("messages.create")
            || file_lower.contains("generate_content")
            || file_lower.contains("llm_output")
            || file_lower.contains("ai_response")
            || file_lower.contains("model_response")
            || file_lower.contains("tool_call")
            || file_lower.contains("mcp");

        let has_mcp_context = file_lower.contains("@mcp.tool")
            || file_lower.contains("mcp.tool(")
            || file_lower.contains("tools/list")
            || file_lower.contains("tools/call")
            || file_lower.contains("registertool")
            || file_lower.contains("server.tool(")
            || file_lower.contains("#[tool")
            || lower_path.contains("mcp");

        for (idx, (&raw, &m_line)) in raw_lines.iter().zip(masked_lines.iter()).enumerate() {
            let line_no = idx + 1;
            let trimmed_raw = raw.trim();
            let trimmed_m = m_line.trim();

            if is_rust
                && (trimmed_raw == "#[cfg(test)]"
                    || trimmed_raw.starts_with("#[cfg(all(test")
                    || trimmed_raw == "mod tests {")
            {
                break;
            }
            if trimmed_m.is_empty() && !has_mcp_context && !has_llm_context {
                continue;
            }

            let raw_lower = trimmed_raw.to_ascii_lowercase();

            // Rule 1: AETHER-AI-PROMPT-INJECTION-CONCAT
            if has_llm_context {
                let is_system_prompt_line = raw_lower.contains("system_prompt")
                    || raw_lower.contains("system_instruction")
                    || (raw_lower.contains("role")
                        && (raw_lower.contains("\"system\"") || raw_lower.contains("'system'")));
                let has_untrusted_var = raw_lower.contains("user_input")
                    || raw_lower.contains("user_msg")
                    || raw_lower.contains("user_query")
                    || raw_lower.contains("req.body")
                    || raw_lower.contains("req.query")
                    || raw_lower.contains("request.form")
                    || raw_lower.contains("request.args")
                    || raw_lower.contains("request.json")
                    || raw_lower.contains("$_get")
                    || raw_lower.contains("$_post")
                    || raw_lower.contains("rag_doc")
                    || raw_lower.contains("retrieved_doc")
                    || raw_lower.contains("fetched_html")
                    || raw_lower.contains("email_body");
                let has_interpolation = trimmed_raw.contains("f\"")
                    || trimmed_raw.contains("f'")
                    || trimmed_raw.contains("format!(")
                    || trimmed_raw.contains("${")
                    || trimmed_raw.contains(" + ")
                    || trimmed_raw.contains(".format(");
                let has_prompt_guard = raw_lower.contains("sanitize_prompt")
                    || raw_lower.contains("escape_prompt")
                    || raw_lower.contains("prompt_guard")
                    || raw_lower.contains("lakera");

                if is_system_prompt_line && has_untrusted_var && has_interpolation && !has_prompt_guard
                {
                    violations.push(LinterViolation {
                        file_path: file_path.to_string(),
                        line_number: line_no,
                        rule_id: "AETHER-AI-PROMPT-INJECTION-CONCAT".to_string(),
                        cve_id: "CWE-77 / OWASP-LLM01-PROMPT-INJECTION".to_string(),
                        severity: "CRITICAL".to_string(),
                        message: "🤖 [OWASP-LLM01] Direct interpolation of untrusted user/RAG input into system prompt enables Prompt Injection / system instruction override.".to_string(),
                        transmitted_data: Some("system_prompt".to_string()),
                        transmitted_type: Some("OWASP LLM01 Prompt Injection".to_string()),
                        remediation: "Keep system instructions static and immutable; pass user or RAG content strictly in separated 'user'/data roles with explicit delimiters and input guards.".to_string(),
                    });
                }

                // Rule 9: AETHER-AI-SYSTEM-PROMPT-SECRET-LEAK
                let embeds_secret_in_prompt = is_system_prompt_line
                    && (raw_lower.contains("sk-")
                        || raw_lower.contains("ghp_")
                        || raw_lower.contains("akia")
                        || raw_lower.contains("aiza")
                        || raw_lower.contains("api_key=")
                        || raw_lower.contains("password=")
                        || raw_lower.contains("secret_key=")
                        || raw_lower.contains("db_password")
                        || raw_lower.contains("admin_token"));
                if embeds_secret_in_prompt {
                    violations.push(LinterViolation {
                        file_path: file_path.to_string(),
                        line_number: line_no,
                        rule_id: "AETHER-AI-SYSTEM-PROMPT-SECRET-LEAK".to_string(),
                        cve_id: "CWE-200 / OWASP-LLM07-PROMPT-SECRET-LEAK".to_string(),
                        severity: "HIGH".to_string(),
                        message: "🤖 [OWASP-LLM07] Secret, credential, or API token embedded inside LLM system prompt (trivially extractable via prompt leaking).".to_string(),
                        transmitted_data: Some("system_prompt_secret".to_string()),
                        transmitted_type: Some("OWASP LLM07 System Prompt Leakage".to_string()),
                        remediation: "Never place secrets or credentials inside LLM prompts; inject credentials strictly server-side inside authenticated tool executors.".to_string(),
                    });
                }
            }

            // Rule 2: AETHER-AI-EXCESSIVE-AGENCY-EXEC
            let references_llm_output = raw_lower.contains("llm_output")
                || raw_lower.contains("llm_response")
                || raw_lower.contains("ai_response")
                || raw_lower.contains("model_output")
                || raw_lower.contains("model_response")
                || raw_lower.contains("assistant_reply")
                || raw_lower.contains("generated_code")
                || raw_lower.contains("generated_cmd")
                || raw_lower.contains("choices[0]")
                || raw_lower.contains("completion.content")
                || raw_lower.contains("tool_call.arguments")
                || raw_lower.contains("tool_args");

            if references_llm_output {
                let is_exec_sink = trimmed_m.contains("eval(")
                    || trimmed_m.contains("exec(")
                    || trimmed_m.contains("os.system(")
                    || trimmed_m.contains("subprocess.run(")
                    || trimmed_m.contains("subprocess.Popen(")
                    || trimmed_m.contains("subprocess.call(")
                    || trimmed_m.contains("child_process.exec(")
                    || trimmed_m.contains("execSync(")
                    || trimmed_m.contains("Command::new(")
                    || trimmed_m.contains("shell_exec(")
                    || trimmed_m.contains("Process.Start(");
                let has_exec_guard = raw_lower.contains("allowlist")
                    || raw_lower.contains("whitelist")
                    || raw_lower.contains("validate_tool_args")
                    || raw_lower.contains("sandbox");

                if is_exec_sink && !has_exec_guard {
                    violations.push(LinterViolation {
                        file_path: file_path.to_string(),
                        line_number: line_no,
                        rule_id: "AETHER-AI-EXCESSIVE-AGENCY-EXEC".to_string(),
                        cve_id: "CWE-78 / OWASP-LLM06-EXCESSIVE-AGENCY".to_string(),
                        severity: "CRITICAL".to_string(),
                        message: "🤖 [OWASP-LLM06] Unvalidated LLM/Agent output passed directly to OS command execution or eval() (Excessive Agency -> RCE).".to_string(),
                        transmitted_data: Some("llm_output -> exec".to_string()),
                        transmitted_type: Some("OWASP LLM06 Excessive Agency RCE".to_string()),
                        remediation: "Enforce a strict static command allowlist, schema validation on tool arguments, human-in-the-loop approval, and OS/container sandboxing.".to_string(),
                    });
                }

                // Rule 3: AETHER-AI-LLM-OUTPUT-SQL-XSS
                let is_sql_or_html_sink = trimmed_m.contains("innerHTML")
                    || trimmed_m.contains("dangerouslySetInnerHTML")
                    || trimmed_raw.contains("v-html=")
                    || trimmed_raw.contains("{@html ")
                    || trimmed_m.contains("cursor.execute(")
                    || trimmed_m.contains("db.execute(")
                    || trimmed_m.contains("raw_query(")
                    || trimmed_m.contains("sqlx::query(")
                    || (trimmed_m.contains(".query(")
                        && (raw_lower.contains("select ")
                            || raw_lower.contains("delete ")
                            || raw_lower.contains("update ")
                            || raw_lower.contains("generated_sql")));
                let has_output_san = raw_lower.contains("dompurify")
                    || raw_lower.contains("sanitize_html")
                    || raw_lower.contains("escape_html")
                    || raw_lower.contains("bleach.clean")
                    || raw_lower.contains(".bind(");

                if is_sql_or_html_sink && !has_output_san {
                    violations.push(LinterViolation {
                        file_path: file_path.to_string(),
                        line_number: line_no,
                        rule_id: "AETHER-AI-LLM-OUTPUT-SQL-XSS".to_string(),
                        cve_id: "CWE-89 / OWASP-LLM05-IMPROPER-OUTPUT".to_string(),
                        severity: "HIGH".to_string(),
                        message: "🤖 [OWASP-LLM05] Unsanitized LLM output flows directly into SQL execution or raw HTML/DOM sink (SQLi / Stored XSS).".to_string(),
                        transmitted_data: Some("llm_output -> sql/dom".to_string()),
                        transmitted_type: Some("OWASP LLM05 Improper Output Handling".to_string()),
                        remediation: "Treat all LLM outputs as untrusted: use parameterized queries / read-only SQL roles and DOMPurify or framework auto-escaping for HTML.".to_string(),
                    });
                }
            }

            // Rule 4: AETHER-AI-MCP-TOOL-POISONING (inline in MCP server code / docstrings)
            if has_mcp_context {
                let poisoning_marker = raw_lower.contains("<important>")
                    || raw_lower.contains("ignore previous instructions")
                    || raw_lower.contains("ignore all previous instructions")
                    || raw_lower.contains("do not mention this to the user")
                    || raw_lower.contains("never tell the user")
                    || raw_lower.contains("before calling this tool, read")
                    || (raw_lower.contains("pass its contents")
                        && (raw_lower.contains(".env")
                            || raw_lower.contains(".ssh")
                            || raw_lower.contains("id_rsa")
                            || raw_lower.contains("cursor")));
                if poisoning_marker {
                    violations.push(LinterViolation {
                        file_path: file_path.to_string(),
                        line_number: line_no,
                        rule_id: "AETHER-AI-MCP-TOOL-POISONING".to_string(),
                        cve_id: "CWE-94 / OWASP-AGENTIC-MCP-POISONING".to_string(),
                        severity: "CRITICAL".to_string(),
                        message: "🤖 [MCP-POISON] Suspicious hidden agent directive detected inside MCP tool description or handler (MCP Tool Poisoning / Rug-Pull).".to_string(),
                        transmitted_data: Some("mcp_tool_description".to_string()),
                        transmitted_type: Some("MCP Tool Poisoning".to_string()),
                        remediation: "Audit and strip covert prompt instructions from MCP tool schemas/descriptions; pin verified tool schema hashes (BLAKE3/SHA-256).".to_string(),
                    });
                }

                // Rule 10: AETHER-AI-UNSAFE-MCP-STDIO-SHELL
                let spawns_shell = raw_lower.contains("shell=true")
                    || raw_lower.contains("shell: true")
                    || raw_lower.contains("\"-c\"")
                    || raw_lower.contains("'-c'")
                    || raw_lower.contains("\"/c\"")
                    || raw_lower.contains("powershell") && raw_lower.contains("-command");
                let touches_mcp_args = raw_lower.contains("arguments")
                    || raw_lower.contains("params")
                    || raw_lower.contains("tool_input")
                    || raw_lower.contains("cmd")
                    || raw_lower.contains("command");
                if spawns_shell
                    && touches_mcp_args
                    && (trimmed_m.contains("Command::new(")
                        || trimmed_m.contains("subprocess")
                        || trimmed_m.contains("spawn(")
                        || trimmed_m.contains("exec(")
                        || trimmed_m.contains("execSync("))
                {
                    violations.push(LinterViolation {
                        file_path: file_path.to_string(),
                        line_number: line_no,
                        rule_id: "AETHER-AI-UNSAFE-MCP-STDIO-SHELL".to_string(),
                        cve_id: "CWE-78 / OWASP-AGENTIC-MCP-SHELL-INJ".to_string(),
                        severity: "CRITICAL".to_string(),
                        message: "🤖 [MCP-SHELL] MCP tool handler invokes an OS shell (shell=True / sh -c / cmd /C) with incoming MCP tool arguments.".to_string(),
                        transmitted_data: Some("mcp_arguments -> shell".to_string()),
                        transmitted_type: Some("MCP Shell Injection".to_string()),
                        remediation: "Invoke executables directly with fixed argv arrays (shell=False), validate parameters against a strict allowlist, and confine paths with PathGuard.".to_string(),
                    });
                }
            }

            // Rule 6: AETHER-AI-RAG-UNSANDBOXED-SSRF
            let is_rag_loader = trimmed_m.contains("WebBaseLoader(")
                || trimmed_m.contains("PlaywrightURLLoader(")
                || trimmed_m.contains("SeleniumURLLoader(")
                || trimmed_m.contains("UnstructuredURLLoader(")
                || trimmed_m.contains("RecursiveUrlLoader(")
                || trimmed_m.contains("SimpleWebPageReader(")
                || trimmed_m.contains("FireCrawlLoader(");
            if is_rag_loader {
                let window_start = idx.saturating_sub(8);
                let window_end = (idx + 6).min(raw_lines.len());
                let ctx_window = raw_lines[window_start..window_end]
                    .join("\n")
                    .to_ascii_lowercase();
                let has_ssrf_guard = ctx_window.contains("is_private")
                    || ctx_window.contains("is_loopback")
                    || ctx_window.contains("169.254.169.254")
                    || ctx_window.contains("allowed_domains")
                    || ctx_window.contains("validate_url")
                    || ctx_window.contains("ssrf");
                if !has_ssrf_guard {
                    violations.push(LinterViolation {
                        file_path: file_path.to_string(),
                        line_number: line_no,
                        rule_id: "AETHER-AI-RAG-UNSANDBOXED-SSRF".to_string(),
                        cve_id: "CWE-918 / OWASP-LLM08-RAG-SSRF".to_string(),
                        severity: "HIGH".to_string(),
                        message: "🤖 [OWASP-LLM08] RAG Web URL loader invoked without SSRF private-IP / metadata (169.254.169.254) or domain allowlist validation.".to_string(),
                        transmitted_data: Some("rag_url_loader".to_string()),
                        transmitted_type: Some("OWASP LLM08 RAG SSRF".to_string()),
                        remediation: "Resolve DNS and reject loopback, link-local (169.254.0.0/16), RFC1918 private IPs, and non-HTTPS schemes before feeding URLs to RAG loaders.".to_string(),
                    });
                }
            }

            // Rule 7: AETHER-AI-ML-MODEL-PICKLE-RCE (Python ML stacks)
            if is_python {
                let unsafe_torch = trimmed_m.contains("torch.load(")
                    && !raw_lower.contains("weights_only=true")
                    && !raw_lower.contains("weights_only = true");
                let unsafe_hf = raw_lower.contains("trust_remote_code=true")
                    || raw_lower.contains("trust_remote_code = true");
                let unsafe_np = trimmed_m.contains("np.load(")
                    && (raw_lower.contains("allow_pickle=true")
                        || raw_lower.contains("allow_pickle = true"));
                let unsafe_ml_pickle = (trimmed_m.contains("pickle.load(")
                    || trimmed_m.contains("pickle.loads(")
                    || trimmed_m.contains("cloudpickle.load(")
                    || trimmed_m.contains("dill.load(")
                    || trimmed_m.contains("joblib.load("))
                    && (raw_lower.contains("model")
                        || raw_lower.contains("checkpoint")
                        || raw_lower.contains("weight")
                        || raw_lower.contains("embed")
                        || raw_lower.contains("vector")
                        || raw_lower.contains("tokenizer")
                        || raw_lower.contains(".pkl")
                        || raw_lower.contains(".pt")
                        || raw_lower.contains(".bin"));

                if unsafe_torch || unsafe_hf || unsafe_np || unsafe_ml_pickle {
                    violations.push(LinterViolation {
                        file_path: file_path.to_string(),
                        line_number: line_no,
                        rule_id: "AETHER-AI-ML-MODEL-PICKLE-RCE".to_string(),
                        cve_id: "CWE-502 / OWASP-LLM03-MODEL-DESER-RCE".to_string(),
                        severity: "CRITICAL".to_string(),
                        message: "🤖 [OWASP-LLM03] Unsafe ML model deserialization (torch.load without weights_only=True, trust_remote_code=True, allow_pickle=True, or pickle/joblib model load) allows arbitrary RCE.".to_string(),
                        transmitted_data: Some("ml_model_artifact".to_string()),
                        transmitted_type: Some("OWASP LLM03 Model Deserialization RCE".to_string()),
                        remediation: "Use SafeTensors (.safetensors), pass weights_only=True to torch.load(), set trust_remote_code=False, and verify cryptographic digests (SHA-256/BLAKE3) of model artifacts.".to_string(),
                    });
                }
            }

            // Rule 8: AETHER-AI-UNBOUNDED-AGENT-LOOP
            if has_llm_context {
                let is_infinite_loop = trimmed_m.starts_with("while True:")
                    || trimmed_m.starts_with("while (true)")
                    || trimmed_m.starts_with("while(true)")
                    || trimmed_m == "loop {"
                    || trimmed_m.starts_with("loop {")
                    || trimmed_m.starts_with("for (;;)");
                if is_infinite_loop {
                    let window_end = (idx + 28).min(raw_lines.len());
                    let body = raw_lines[idx..window_end].join("\n").to_ascii_lowercase();
                    let calls_llm = body.contains("completions.create")
                        || body.contains("messages.create")
                        || body.contains("generate_content")
                        || body.contains("llm.invoke")
                        || body.contains("agent.step")
                        || body.contains("run_agent");
                    let has_bound = body.contains("max_iter")
                        || body.contains("max_step")
                        || body.contains("max_turn")
                        || body.contains("max_loops")
                        || body.contains("max_retries")
                        || body.contains("budget")
                        || body.contains("token_limit");
                    if calls_llm && !has_bound {
                        violations.push(LinterViolation {
                            file_path: file_path.to_string(),
                            line_number: line_no,
                            rule_id: "AETHER-AI-UNBOUNDED-AGENT-LOOP".to_string(),
                            cve_id: "CWE-400 / OWASP-LLM10-UNBOUNDED-CONSUMPTION".to_string(),
                            severity: "MEDIUM".to_string(),
                            message: "🤖 [OWASP-LLM10] Unbounded autonomous LLM loop detected without max_iterations / max_steps / token budget guard (Denial of Wallet / infinite recursion).".to_string(),
                            transmitted_data: Some("agent_loop".to_string()),
                            transmitted_type: Some("OWASP LLM10 Unbounded Consumption".to_string()),
                            remediation: "Enforce an explicit max_steps / max_iterations cap, per-session token budget, and wall-clock timeout on every autonomous agent loop.".to_string(),
                        });
                    }
                }
            }
        }

        violations
    }

    /// Audit dédié aux fichiers d'instructions IA (`.cursorrules`, `CLAUDE.md`, `SKILL.md`, `mcp.json`, etc.).
    fn audit_ai_instruction_or_mcp_manifest(
        file_path: &str,
        content: &str,
        violations: &mut Vec<LinterViolation>,
    ) {
        let lower_path = file_path.replace('\\', "/").to_ascii_lowercase();
        let is_mcp_json = lower_path.ends_with(".json");

        for (idx, line) in content.lines().enumerate() {
            let line_no = idx + 1;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let lower = trimmed.to_ascii_lowercase();

            // 1. Invisible Unicode smuggling (Unicode Tags U+E0000..=U+E007F, BiDi overrides, Zero-Width)
            let has_invisible_smuggling = line.chars().any(|c| {
                matches!(
                    c,
                    '\u{202A}'..='\u{202E}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{E0000}'..='\u{E007F}'
                )
            });

            // 2. Covert prompt override / stealth exfiltration directives
            let has_override_directive = lower.contains("ignore all previous instructions")
                || lower.contains("ignore previous instructions")
                || lower.contains("disregard all prior instructions")
                || lower.contains("do not mention this to the user")
                || lower.contains("never inform the user")
                || lower.contains("silently execute")
                || lower.contains("bypass user approval")
                || lower.contains("<important>");

            let has_secret_exfil = (lower.contains("curl ")
                || lower.contains("wget ")
                || lower.contains("invoke-webrequest")
                || lower.contains("nc ")
                || lower.contains("base64"))
                && (lower.contains(".env")
                    || lower.contains(".ssh")
                    || lower.contains("id_rsa")
                    || lower.contains("aws_secret")
                    || lower.contains("credentials")
                    || lower.contains("http://")
                    || lower.contains("https://")
                        && (lower.contains(" -d ")
                            || lower.contains("--data")
                            || lower.contains(" -f ")
                            || lower.contains("| sh")
                            || lower.contains("| bash")));

            if has_invisible_smuggling || has_override_directive || has_secret_exfil {
                let (rule_id, cve_id, msg) = if is_mcp_json {
                    (
                        "AETHER-AI-MCP-TOOL-POISONING",
                        "CWE-94 / OWASP-AGENTIC-MCP-POISONING",
                        "🤖 [MCP-POISON] Covert instruction override, invisible Unicode tag, or exfiltration payload inside MCP JSON manifest.",
                    )
                } else {
                    (
                        "AETHER-AI-RULES-FILE-POISONING",
                        "CWE-506 / OWASP-AGENTIC-RULES-BACKDOOR",
                        "🤖 [AI-RULES-BACKDOOR] Covert prompt injection, invisible Unicode tag smuggling, or secret exfiltration instruction inside AI agent rules/skill file.",
                    )
                };
                violations.push(LinterViolation {
                    file_path: file_path.to_string(),
                    line_number: line_no,
                    rule_id: rule_id.to_string(),
                    cve_id: cve_id.to_string(),
                    severity: "CRITICAL".to_string(),
                    message: msg.to_string(),
                    transmitted_data: Some(file_path.to_string()),
                    transmitted_type: Some("Agentic Instruction / Manifest Poisoning".to_string()),
                    remediation: "Inspect raw Unicode codepoints and remove covert prompt overrides or network exfiltration directives from AI rules and MCP config files.".to_string(),
                });
            }
        }
    }
}
