//! Code & Architectural Invariant Engine
//!
//! Evaluates source code, configuration manifests, and Git diffs against
//! enterprise architectural invariants, security boundaries, and temporal deprecation
//! policies without requiring heavy external linters.

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InvariantSeverity {
    Critical, // Blocks CI/CD deployment immediately
    High,     // Blocks deployment unless explicit override granted
    Medium,   // Warning requiring architectural review note
    Low,      // Advisory notice
}

impl InvariantSeverity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Critical => "CRITICAL",
            Self::High => "HIGH",
            Self::Medium => "MEDIUM",
            Self::Low => "LOW",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvariantRule {
    pub id: String,
    pub name: String,
    pub category: String, // "Security", "Architecture", "TemporalDeprecation", "Reliability"
    pub severity: InvariantSeverity,
    pub description: String,
    pub pattern: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvariantViolation {
    pub rule_id: String,
    pub rule_name: String,
    pub category: String,
    pub severity: InvariantSeverity,
    pub file_path: String,
    pub line_number: usize,
    pub line_snippet: String,
    pub message: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditVerdict {
    Pass,
    Advisory,
    Block,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeAuditReport {
    pub target: String,
    pub total_lines_audited: usize,
    pub total_rules_evaluated: usize,
    pub violations_count: usize,
    pub critical_count: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub low_count: usize,
    pub verdict: AuditVerdict,
    pub violations: Vec<InvariantViolation>,
    pub execution_duration_ms: f64,
}

pub struct CodeInvariantChecker {
    built_in_rules: Vec<(InvariantRule, Regex)>,
}

impl Default for CodeInvariantChecker {
    fn default() -> Self {
        Self::new()
    }
}

impl CodeInvariantChecker {
    pub fn new() -> Self {
        static BUILT_IN_RULES: std::sync::OnceLock<Vec<(InvariantRule, Regex)>> =
            std::sync::OnceLock::new();
        let built_in_rules = BUILT_IN_RULES
            .get_or_init(|| {
                let rules = vec![
            InvariantRule {
                id: "INV-SEC-RAW-SQL".to_string(),
                name: "Unparameterized Raw SQL Interpolation".to_string(),
                category: "Security".to_string(),
                severity: InvariantSeverity::Critical,
                description: "Detects direct string concatenation or formatting inside SQL queries across Rust, TypeScript/JS, Python, and Go, risking SQL injection.".to_string(),
                pattern: r#"(?i)(?:format!\s*\(\s*"[^"]*\b(?:SELECT\s+[^"]*\bFROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|DROP\s+TABLE|ALTER\s+TABLE)\b[^"]*\{|fmt\.Sprintf\s*\(\s*"[^"]*\b(?:SELECT\s+[^"]*\bFROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b[^"]*%[svqd]|\b(?:SELECT\s+.*\bFROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b.*(?:\$\{.*\}|\+\s*[a-zA-Z_@])|text\s*\(\s*[rb]?f(?:"[^"]*\b(?:select|insert|update|delete|drop|alter)\b[^"]*\{|'[^']*\b(?:select|insert|update|delete|drop|alter)\b[^']*\{)|\.raw\s*\(\s*[rb]?f(?:"[^"]*\b(?:select|insert|update|delete|drop|alter)\b[^"]*\{|'[^']*\b(?:select|insert|update|delete|drop|alter)\b[^']*\{)|[rb]?f(?:"[^"]*\b(?:select\s+.*\bfrom|insert\s+into|update\s+\w+\s+set|delete\s+from|drop\s+table|alter\s+table)\b[^"]*\{|'[^']*\b(?:select\s+.*\bfrom|insert\s+into|update\s+\w+\s+set|delete\s+from|drop\s+table|alter\s+table)\b[^']*\{)|\b(?:execute|executemany|executescript|query|raw|read_sql)\s*\(\s*[rb]?f(?:"[^"]*\b(?:select|insert|update|delete|drop|alter)\b[^"]*\{|'[^']*\b(?:select|insert|update|delete|drop|alter)\b[^']*\{)|\b(?:execute|executemany|executescript|query|raw|read_sql)\s*\(\s*(?:"[^"]*\b(?:select|insert|update|delete|drop|alter)\b[^"]*"|'[^']*\b(?:select|insert|update|delete|drop|alter)\b[^']*')\s*(?:%\s*[\w(\[]|\.format\s*\())"#.to_string(),
                remediation: "Use parameterized queries ($1, ?), prepared statements, or an approved query builder/ORM.".to_string(),
            },
            InvariantRule {
                id: "INV-SEC-EVAL-EXEC".to_string(),
                name: "Dynamic Code Execution / Command Injection / Dangerous HTML".to_string(),
                category: "Security".to_string(),
                severity: InvariantSeverity::Critical,
                description: "Detects arbitrary code execution primitives (eval, exec, Invoke-Expression), shell injection, or unsanitized DOM rendering.".to_string(),
                pattern: r#"(?:\beval\s*\(|\beval\s+["'$]|(?:^|[^.\w])exec\s*\(|\bnew\s+Function\s*\(|(?:^|[^.\w])Function\s*\(|\bos\.(?:system|popen)\s*\(|dangerouslySetInnerHTML|\.(?:innerHTML|outerHTML)\s*=|\bdocument\.write\s*\(|\bbypassSecurityTrustHtml\s*\(|child_process\.exec\s*\(|\b(?:spawn|execFile)(?:Sync)?\s*\([^;]*\bshell\s*:\s*true|\bCommand::new\s*\(\s*["'](?:sh|bash|cmd|powershell|pwsh)["']\s*\).*?["'](?:-c|/c|/C)["'].*?(?:format!|\.arg\s*\()|\bexec\.Command\s*\(\s*["'](?:sh|bash|cmd)["']\s*,\s*["'](?:-c|/c|/C)["']|\bsubprocess\.\w+\s*\([^)]*\bshell\s*=\s*True|\bInvoke-Expression\b|\biex\s+\$|\bset(?:Timeout|Interval)\s*\(\s*(?:"[^"]*"|'[^']*'|`[^`]*`)\s*[,)])"#.to_string(),
                remediation: "Avoid runtime string code evaluation; use parameterized argument arrays without shell=True and sanitize DOM nodes.".to_string(),
            },
            InvariantRule {
                id: "INV-SEC-HARDCODED-SECRET".to_string(),
                name: "Hardcoded API Key / Secret Token / Private Key".to_string(),
                category: "Security".to_string(),
                severity: InvariantSeverity::Critical,
                description: "Detects hardcoded high-entropy tokens, AWS keys, GitHub PATs, Stripe/OpenRouter/OpenAI keys, JWTs, or PEM private keys.".to_string(),
                pattern: r#"(?:AKIA[0-9A-Z]{16}|(?:ghp|gho|ghu|ghs)_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{22,}|glpat-[A-Za-z0-9_\-]{20,}|xox[baprs]-[A-Za-z0-9\-]{10,}|AIza[0-9A-Za-z_\-]{35}|sk-(?:or-v1-|proj-|ant-)?[a-zA-Z0-9_\-]{24,}|\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{20,}\b|\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b|-----BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE\s+KEY-----|(?i)(?:api_key|secret_key|private_key|auth_token|aws_secret_access_key)\s*[:=]\s*["'][A-Za-z0-9_\-\./+=]{16,}["'])"#.to_string(),
                remediation: "Extract secrets into secure environment variables, cloud secrets vaults, or KMS.".to_string(),
            },
            InvariantRule {
                id: "INV-SEC-MEMORY-UNSAFE".to_string(),
                name: "Memory-Unsafe C/C++/CUDA Buffer Call or Unguarded Rust Transmute".to_string(),
                category: "Security".to_string(),
                severity: InvariantSeverity::High,
                description: "Detects banned unbounded C/C++/CUDA buffer functions (strcpy, strcat, sprintf, gets) or unguarded Rust std::mem::transmute / from_utf8_unchecked / *const->*mut cast.".to_string(),
                pattern: r#"(?:\b(?:strcpy|strcat|sprintf|vsprintf|gets)\s*\(|\bstd::mem::transmute\b|\bfrom_utf8_unchecked\s*\(|as\s+\*const\s+\w+\s+as\s+\*mut\s+\w+)"#.to_string(),
                remediation: "In C/C++/CUDA use bounds-checked snprintf/strncpy; in Rust use safe conversions (TryFrom, bytemuck, std::str::from_utf8).".to_string(),
            },
            InvariantRule {
                id: "INV-SEC-PATH-TRAVERSAL".to_string(),
                name: "Unvalidated Path Traversal or Insecure Deserialization".to_string(),
                category: "Security".to_string(),
                severity: InvariantSeverity::High,
                description: "Detects direct filesystem reads from untrusted request parameters or arbitrary object deserialization (pickle.loads, yaml.load without SafeLoader, marshal.loads).".to_string(),
                pattern: r#"(?:\b(?:pickle|marshal|shelve)\.loads?\s*\(|\byaml\.load\s*\([^,)]+\)|(?:fs::read(?:_to_string)?|fs\.readFile|fs\.readFileSync|http\.ServeFile|res\.sendFile|os\.ReadFile|open)\s*\([^;]*(?:req\.|request\.|params\.|query\.|r\.URL))"#.to_string(),
                remediation: "Canonicalize and restrict file paths within a base directory; use yaml.safe_load or structured JSON schemas instead of pickle.".to_string(),
            },
            InvariantRule {
                id: "INV-SEC-WEAK-CRYPTO-TLS".to_string(),
                name: "Disabled TLS Certificate Validation, JWT Bypass, or Weak Crypto/PRNG".to_string(),
                category: "Security".to_string(),
                severity: InvariantSeverity::High,
                description: "Detects disabled TLS verification, skipped JWT signature checks, non-CSPRNG token generation, or MD5/SHA1 password hashing.".to_string(),
                pattern: r#"(?:danger_accept_invalid_certs\s*\(\s*true\s*\)|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']0["']|InsecureSkipVerify\s*:\s*true|\bverify\s*=\s*False\b|verify_signature["']?\s*[:=]\s*[Ff]alse|algorithms\s*[:=]\s*\[[^\]]*["']none["']|ignoreExpiration\s*:\s*true|(?i)(?:md5|sha1)\s*\([^)]*(?:password|salt)|(?i)(?:token|session|secret|nonce|reset)\w*\s*[:=].*Math\.random\s*\(\s*\))"#.to_string(),
                remediation: "Enforce strict TLS/JWT signature verification, use CSPRNG for tokens, and Argon2id or SHA-256/HMAC-SHA256.".to_string(),
            },
            InvariantRule {
                id: "INV-ARCH-DAL-LEAK".to_string(),
                name: "Presentation Layer Direct Database Access".to_string(),
                category: "Architecture".to_string(),
                severity: InvariantSeverity::High,
                description: "Detects direct database client imports or raw connection calls within client/presentation/controller layer files.".to_string(),
                pattern: r#"(?i)(?:import.*from\s*["'](?:rusqlite|@prisma/client|mysql2(?:/promise)?|pg|typeorm|mongoose|better-sqlite3)["']|require\s*\(\s*["'](?:rusqlite|@prisma/client|mysql2(?:/promise)?|pg|typeorm|mongoose|better-sqlite3)["']\)|use\s+(?:rusqlite|sqlx|diesel)::|\bpsycopg2\.connect\s*\(|\bsqlite3\.connect\s*\(|\bmysql\.createConnection\s*\()"#.to_string(),
                remediation: "Route database calls through domain services, repository interfaces, or API gateway endpoints.".to_string(),
            },
            InvariantRule {
                id: "INV-TEMP-DEPRECATED-LIB".to_string(),
                name: "Deprecated / EOL Dependency, Retired AI Model, or Vendor Misattribution".to_string(),
                category: "TemporalDeprecation".to_string(),
                severity: InvariantSeverity::High,
                description: "Detects sunsetted libraries (moment, request, distutils, new Buffer, ioutil.ReadAll), retired EOL AI model IDs, or vendor misattributions.".to_string(),
                pattern: r#"(?:from\s*["'](?:moment|request)["']|require\(["'](?:moment|request)["']\)|\bfrom\s+distutils\b|\bimport\s+distutils\b|\bnew\s+Buffer\s*\(|\bioutil\.(?:ReadAll|ReadFile|WriteFile|TempDir|TempFile)\b|(?i)(?:(?:model|engine|llm|deployment|default_model|model_id|model_name)\s*[:=]\s*["']o[13]["']|["'](?:claude-3-5-(?:sonnet|haiku)(?:-\d{8}|-latest)?|claude-3-(?:opus|sonnet|haiku)(?:-\d{8}|-latest)?|claude-3-7-sonnet(?:-\d{8}|-latest)?|claude-sonnet-4-5(?:-\d{8}|-latest)?|claude-opus-4-1(?:-\d{8}|-latest)?|gpt-4(?:o(?:-\d{4}-\d{2}-\d{2}|-mini)?|-(?:0613|0314|turbo-preview|1106-preview))|gpt-5(?:-(?:mini|nano))?|o3-(?:pro|mini)|o4-mini|openai/o[13]|text-davinci-00[23]|grok-[23](?:-mini|-latest)?|gemini-2\.[05]-(?:pro|flash)(?:-[a-z0-9-]+)?|gemini-3\.6-flash|gemini-live-2\.5-flash-native-audio|(?:google|anthropic)/(?:astra-6|sol-6\.1|gpt-6\.[0-9]+-(?:astra|sol)))["']))"#.to_string(),
                remediation: "Replace with active Dec 2026 standards: moment -> date-fns/Luxon; request -> fetch/reqwest; distutils -> setuptools; new Buffer -> Buffer.from; ioutil -> io/os; retired models -> claude-mythos-5-2 / claude-opus-5-5 / claude-sonnet-5-5 / openai/gpt-6.3-astra / google/gemini-4-carbon / x-ai/grok-4.7.".to_string(),
            },
            InvariantRule {
                id: "INV-TEMP-HALLUCINATED-API".to_string(),
                name: "Hallucinated Standard Library or Framework Method".to_string(),
                category: "TemporalDeprecation".to_string(),
                severity: InvariantSeverity::High,
                description: "Detects non-existent methods commonly hallucinated by LLMs across Rust, TypeScript/JS, Python, and Go.".to_string(),
                pattern: r#"(?:\.(?:is_none_or_empty|to_str_lossy|flatMapAsync)\s*\(|\btokio::time::delay_for\s*\(|\bJSON\.tryParse\s*\(|\bPromise\.waitAll\s*\(|\basyncio\.sleep_ms\s*\(|\bstrings\.ContainsAnyWord\s*\()"#.to_string(),
                remediation: "Use verified standard library APIs: Rust Option::is_none / String::from_utf8_lossy / tokio::time::sleep; JS JSON.parse / Promise.all / Promise.allSettled; Python asyncio.sleep; Go strings.ContainsAny.".to_string(),
            },
            InvariantRule {
                id: "INV-SEC-SSRF-UNCHECKED".to_string(),
                name: "Unvalidated Outbound HTTP Call (SSRF Risk)".to_string(),
                category: "Security".to_string(),
                severity: InvariantSeverity::Medium,
                description: "Detects direct outbound fetch/request using raw request parameters without IP/URL validation.".to_string(),
                pattern: r#"(?:fetch\s*\(\s*(?:req\.params|req\.query|req\.body|params\.)|reqwest::get\s*\(\s*&?url\b|requests\.get\s*\(\s*request\.(?:args|form|json)|http\.Get\s*\(\s*r\.URL\.Query)"#.to_string(),
                remediation: "Validate URLs against private IP ranges (RFC 1918, link-local) before dispatching outbound requests.".to_string(),
            },
            InvariantRule {
                id: "INV-ERR-SILENT-FAIL".to_string(),
                name: "Silent Exception Swallowing".to_string(),
                category: "Reliability".to_string(),
                severity: InvariantSeverity::Medium,
                description: "Detects empty catch/except blocks or discarded Results that hide runtime crashes.".to_string(),
                pattern: r#"(?:catch\s*\([^)]*\)\s*\{\s*\}|except(?:\s+[a-zA-Z0-9_.,\s]+)?\s*:\s*pass\b|let\s+_\s*=\s*(?:std::fs|tokio::fs|rusqlite))"# .to_string(),
                remediation: "Log errors with structured context or propagate with explicit error types.".to_string(),
            },
            InvariantRule {
                id: "INV-REL-ASYNC-BLOCKING".to_string(),
                name: "Blocking Thread Sleep / Sync I/O Inside Async Runtime".to_string(),
                category: "Reliability".to_string(),
                severity: InvariantSeverity::Medium,
                description: "Detects std::thread::sleep, Python time.sleep inside async def, or synchronous child_process.execSync calls that starve async worker threads.".to_string(),
                pattern: r#"(?:\bstd::thread::sleep\s*\(|\btime\.sleep\s*\(|\bchild_process\.execSync\s*\()"#.to_string(),
                remediation: "Use tokio::time::sleep in async Rust, asyncio.sleep in async Python, or async child_process.execFile / spawn in Node.js.".to_string(),
            },
            InvariantRule {
                id: "INV-FORMAL-LEAN4-SOUNDNESS".to_string(),
                name: "Incomplete Formal Proof / Unproved Axiom Escape (Lean 4 / Coq)".to_string(),
                category: "Reliability".to_string(),
                severity: InvariantSeverity::Critical,
                description: "Detects unproved proof obligations (sorry, admit, sorryAx, Admitted., @[implemented_by], @[extern]) that bypass formal kernel verification.".to_string(),
                pattern: r#"(?:\bsorry\b|\badmit\b|\bsorryAx\b|\bAdmitted\.|@\[(?:implemented_by|extern|csimp)\b)"#.to_string(),
                remediation: "Complete all constructive proof obligations without sorry/admit/sorryAx and verify clean axiom dependencies via `#print axioms`.".to_string(),
            },
        ];

                rules
                    .into_iter()
                    .filter_map(|r| Regex::new(&r.pattern).ok().map(|re| (r, re)))
                    .collect()
            })
            .clone();

        Self { built_in_rules }
    }

    /// Audits code content and returns a structured CodeAuditReport.
    pub fn audit_code(
        &self,
        file_path: &str,
        content: &str,
        custom_rules: Option<&[InvariantRule]>,
    ) -> CodeAuditReport {
        let start = Instant::now();
        let lines: Vec<&str> = content.lines().collect();
        let total_lines = lines.len();

        let mut compiled_custom: Vec<(InvariantRule, Regex)> = Vec::new();
        if let Some(custom) = custom_rules {
            for r in custom.iter().take(64) {
                if let Ok(re) = regex::RegexBuilder::new(&r.pattern)
                    .size_limit(1 << 20)
                    .dfa_size_limit(1 << 20)
                    .build()
                {
                    compiled_custom.push((r.clone(), re));
                }
            }
        }

        let total_rules = self.built_in_rules.len() + compiled_custom.len();
        let mut violations = Vec::new();

        // Special check: Architecture DAL leak only triggers on client/frontend/ui/controller paths,
        // and is suppressed if an explicit header comment declares a DAL/db/repository file.
        let header_lower = lines
            .iter()
            .take(3)
            .copied()
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase();
        let is_explicit_dal_header = header_lower.contains("src/db/")
            || header_lower.contains("data-access layer")
            || header_lower.contains("repository layer");
        let path_lower = file_path.to_lowercase();
        let path_segments: Vec<&str> = path_lower.split(['/', '\\']).collect();
        let has_backend_subpath = path_segments.iter().any(|seg| {
            matches!(
                *seg,
                "db" | "database"
                    | "dal"
                    | "models"
                    | "model"
                    | "repositories"
                    | "repository"
                    | "repo"
                    | "services"
                    | "service"
                    | "api"
                    | "backend"
                    | "server"
                    | "migrations"
                    | "storage"
                    | "store"
            )
        });
        let has_frontend_segment = path_segments.iter().any(|seg| {
            matches!(
                *seg,
                "frontend"
                    | "client"
                    | "ui"
                    | "components"
                    | "pages"
                    | "views"
                    | "controllers"
                    | "src-ui"
            )
        }) || (path_segments.contains(&"app")
            && !has_backend_subpath
            && (path_lower.ends_with(".tsx")
                || path_lower.ends_with(".jsx")
                || path_lower.ends_with(".vue")
                || path_lower.ends_with(".svelte")));
        let is_frontend_path = !is_explicit_dal_header
            && (has_frontend_segment
                || header_lower.contains("views/")
                || header_lower.contains("controllers/")
                || header_lower.contains("presentation layer"));

        let file_lower = file_path.to_lowercase();
        let is_rust_file = file_lower.ends_with(".rs");
        let is_sql_file = file_lower.ends_with(".sql");
        let is_formal_proof_ext = file_lower.ends_with(".lean")
            || file_lower.ends_with(".lean4")
            || file_lower.ends_with(".v");
        let is_lean_or_proof_hint = is_formal_proof_ext
            || content.contains("theorem ")
            || content.contains("lemma ")
            || content.contains(":= by")
            || content.contains("Admitted.");
        let is_dash_comment_lang = is_sql_file
            || is_lean_or_proof_hint
            || file_lower.ends_with(".lua")
            || file_lower.ends_with(".hs")
            || file_lower.ends_with(".ada");
        let is_python_context = file_lower.ends_with(".py")
            || file_lower.ends_with(".pyi")
            || file_lower.ends_with(".pyw")
            || file_lower.ends_with(".python")
            || ((file_lower == "unknown" || file_lower.ends_with(".txt"))
                && (content.contains("def ")
                    || content.contains("async def ")
                    || content.contains("import "))
                && !content.contains("fn ")
                && !content.contains("function "));
        let is_hash_comment_lang = file_lower.ends_with(".py")
            || file_lower.ends_with(".pyi")
            || file_lower.ends_with(".sh")
            || file_lower.ends_with(".bash")
            || file_lower.ends_with(".ps1")
            || file_lower.ends_with(".yml")
            || file_lower.ends_with(".yaml")
            || file_lower.ends_with(".rb")
            || file_lower.ends_with(".toml")
            || file_lower.contains(".env");

        // Pass 1: Build comment-stripped logical code lines while preserving string literals and
        // tracking multi-line /* ... */, Lean /- ... -/, and Python """ ... """ docstrings.
        let mut code_lines: Vec<String> = Vec::with_capacity(lines.len());
        let mut in_block_comment = false;
        let mut in_lean_block_comment = false;
        let mut in_py_docstring: Option<&'static str> = None;

        for raw_line in &lines {
            let trimmed = raw_line.trim();
            if in_block_comment {
                if let Some(end_pos) = trimmed.find("*/") {
                    in_block_comment = false;
                    let after = trimmed[end_pos + 2..].trim();
                    if after.is_empty() {
                        code_lines.push(String::new());
                        continue;
                    }
                    let (cleaned, opened_block) = strip_inline_comments(
                        after,
                        is_rust_file,
                        is_dash_comment_lang,
                        is_hash_comment_lang,
                    );
                    if opened_block {
                        in_block_comment = true;
                    }
                    code_lines.push(cleaned);
                    continue;
                }
                // Inside block comment: lines (including leading `*` doc lines) are ignored here only.
                code_lines.push(String::new());
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("/*") {
                if let Some(end_rel) = rest.find("*/") {
                    let after = rest[end_rel + 2..].trim();
                    if after.is_empty() {
                        code_lines.push(String::new());
                        continue;
                    }
                    let (cleaned, opened_block) = strip_inline_comments(
                        after,
                        is_rust_file,
                        is_dash_comment_lang,
                        is_hash_comment_lang,
                    );
                    if opened_block {
                        in_block_comment = true;
                    }
                    code_lines.push(cleaned);
                    continue;
                } else {
                    in_block_comment = true;
                    code_lines.push(String::new());
                    continue;
                }
            }

            if is_lean_or_proof_hint {
                if in_lean_block_comment {
                    if let Some(end_pos) = trimmed.find("-/") {
                        in_lean_block_comment = false;
                        let after = trimmed[end_pos + 2..].trim();
                        if after.is_empty() {
                            code_lines.push(String::new());
                            continue;
                        }
                        let (cleaned, _) = strip_inline_comments(
                            after,
                            is_rust_file,
                            is_dash_comment_lang,
                            is_hash_comment_lang,
                        );
                        code_lines.push(cleaned);
                        continue;
                    }
                    code_lines.push(String::new());
                    continue;
                }
                if let Some(rest) = trimmed.strip_prefix("/-") {
                    if let Some(end_rel) = rest.find("-/") {
                        let after = rest[end_rel + 2..].trim();
                        if after.is_empty() {
                            code_lines.push(String::new());
                            continue;
                        }
                        let (cleaned, _) = strip_inline_comments(
                            after,
                            is_rust_file,
                            is_dash_comment_lang,
                            is_hash_comment_lang,
                        );
                        code_lines.push(cleaned);
                        continue;
                    } else {
                        in_lean_block_comment = true;
                        code_lines.push(String::new());
                        continue;
                    }
                }
            }

            if is_python_context {
                if let Some(active_delim) = in_py_docstring {
                    if let Some(end_pos) = trimmed.find(active_delim) {
                        in_py_docstring = None;
                        let mut after = trimmed[end_pos + active_delim.len()..]
                            .trim()
                            .trim_start_matches(';')
                            .trim();
                        // Strip any chained same-line triple-quoted literals before trailing code
                        while let Some(d) = if after.starts_with("\"\"\"") {
                            Some("\"\"\"")
                        } else if after.starts_with("'''") {
                            Some("'''")
                        } else {
                            None
                        } {
                            if let Some(r) = after.strip_prefix(d) {
                                if let Some(c_pos) = r.find(d) {
                                    after = r[c_pos + d.len()..].trim().trim_start_matches(';').trim();
                                } else {
                                    in_py_docstring = Some(d);
                                    after = "";
                                    break;
                                }
                            }
                        }
                        if after.is_empty() {
                            code_lines.push(String::new());
                        } else {
                            let (cleaned, _) = strip_inline_comments(
                                after,
                                is_rust_file,
                                is_dash_comment_lang,
                                is_hash_comment_lang,
                            );
                            code_lines.push(cleaned);
                        }
                    } else {
                        code_lines.push(String::new());
                    }
                    continue;
                }

                let opening_delim = if trimmed.starts_with("\"\"\"") {
                    Some("\"\"\"")
                } else if trimmed.starts_with("'''") {
                    Some("'''")
                } else {
                    None
                };
                if let Some(first_delim) = opening_delim {
                    let mut cursor = trimmed;
                    let mut entered_multiline = false;
                    while let Some(d) = if cursor.starts_with("\"\"\"") {
                        Some("\"\"\"")
                    } else if cursor.starts_with("'''") {
                        Some("'''")
                    } else {
                        None
                    } {
                        let _ = first_delim;
                        if let Some(rest) = cursor.strip_prefix(d) {
                            if let Some(close_rel) = rest.find(d) {
                                cursor = rest[close_rel + d.len()..]
                                    .trim()
                                    .trim_start_matches(';')
                                    .trim();
                            } else {
                                in_py_docstring = Some(d);
                                entered_multiline = true;
                                break;
                            }
                        } else {
                            break;
                        }
                    }
                    if entered_multiline || cursor.is_empty() {
                        code_lines.push(String::new());
                    } else {
                        let (cleaned, _) = strip_inline_comments(
                            cursor,
                            is_rust_file,
                            is_dash_comment_lang,
                            is_hash_comment_lang,
                        );
                        code_lines.push(cleaned);
                    }
                    continue;
                }
            }

            let is_hash_line_comment = trimmed.starts_with('#')
                && !trimmed.starts_with("#[")
                && !trimmed.starts_with("#![")
                && !trimmed.starts_with("#include")
                && !trimmed.starts_with("#define")
                && !trimmed.starts_with("#pragma")
                && !trimmed.starts_with("#if")
                && !trimmed.starts_with("#elif")
                && !trimmed.starts_with("#else")
                && !trimmed.starts_with("#endif");

            if trimmed.is_empty()
                || trimmed.starts_with("//")
                || is_hash_line_comment
                || (is_dash_comment_lang && trimmed.starts_with("--"))
            {
                code_lines.push(String::new());
                continue;
            }

            let (cleaned, opened_block) = strip_inline_comments(
                raw_line,
                is_rust_file,
                is_dash_comment_lang,
                is_hash_comment_lang,
            );
            if opened_block {
                in_block_comment = true;
            }
            code_lines.push(cleaned);
        }

        let stripped_code_all = code_lines.join("\n");
        let has_any_fn_decl = stripped_code_all.contains("fn ")
            || stripped_code_all.contains("function ")
            || stripped_code_all.contains("def ");
        let has_untrusted_url_param = stripped_code_all.contains("request.args[")
            || stripped_code_all.contains("request.args.get(")
            || stripped_code_all.contains("req.query.")
            || stripped_code_all.contains("req.params.")
            || stripped_code_all.contains("r.URL.Query()");
        let has_sql_table_allowlist = stripped_code_all.contains("TABLES = {")
            || stripped_code_all.contains("ALLOWED_TABLES")
            || stripped_code_all.contains("VALID_TABLES");
        let is_formal_proof_context = is_formal_proof_ext
            || stripped_code_all.contains("theorem ")
            || stripped_code_all.contains("lemma ")
            || stripped_code_all.contains(":= by")
            || stripped_code_all.contains("Admitted.");

        let mut in_async_scope = !has_any_fn_decl;
        let mut spawn_blocking_line: Option<usize> = None;
        let mut sql_window_skip_until: usize = 0;

        for (idx, code_line) in code_lines.iter().enumerate() {
            let line_num = idx + 1;
            let trimmed = code_line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let line = code_line.as_str();

            // Track async vs synchronous function scope for INV-REL-ASYNC-BLOCKING
            if trimmed.contains("async fn ")
                || trimmed.contains("async def ")
                || trimmed.contains("async move")
                || trimmed.contains("async {")
                || trimmed.contains("async function ")
                || trimmed.starts_with("#[tokio::")
            {
                in_async_scope = true;
                spawn_blocking_line = None;
            } else if (trimmed.starts_with("pub fn ")
                || trimmed.starts_with("fn ")
                || trimmed.starts_with("def "))
                && !trimmed.contains("async ")
            {
                in_async_scope = false;
                spawn_blocking_line = None;
            }

            if trimmed.contains("spawn_blocking")
                || trimmed.contains("run_in_executor")
                || trimmed.contains("asyncio.to_thread")
            {
                spawn_blocking_line = Some(idx);
            }

            for (rule, regex) in self.built_in_rules.iter().chain(compiled_custom.iter()) {
                if rule.id == "INV-FORMAL-LEAN4-SOUNDNESS" && !is_formal_proof_context {
                    continue;
                }
                if rule.id == "INV-TEMP-DEPRECATED-LIB"
                    && (trimmed.contains(".contains(")
                        || trimmed.contains(".starts_with(")
                        || trimmed.contains(".ends_with(")
                        || trimmed.contains("has_word_phrase("))
                {
                    continue; // Validation predicate inspecting input for retired model IDs
                }
                if rule.id == "INV-ARCH-DAL-LEAK" && !is_frontend_path {
                    continue; // Skip DAL leak check on backend files
                }

                if rule.id == "INV-REL-ASYNC-BLOCKING" {
                    let local_spawn_blocking = spawn_blocking_line
                        .map(|sb_idx| idx.saturating_sub(sb_idx) <= 12)
                        .unwrap_or(false);
                    if local_spawn_blocking {
                        continue; // Blocking sleep genuinely inside nearby spawn_blocking / run_in_executor
                    }
                    if line.contains("std::thread::sleep") && !in_async_scope {
                        continue; // Legitimate synchronous sleep inside non-async function
                    }
                    if line.contains("time.sleep") && (!in_async_scope || !stripped_code_all.contains("async def ")) {
                        continue; // Legitimate synchronous Python script sleep
                    }
                }

                if rule.id == "INV-SEC-EVAL-EXEC" && line.contains("dangerouslySetInnerHTML") {
                    let dom_start = idx.saturating_sub(8);
                    let local_dompurify = code_lines[dom_start..=idx]
                        .iter()
                        .any(|cl| cl.contains("DOMPurify.sanitize") || cl.contains("sanitizeHtml("));
                    if local_dompurify {
                        continue; // Sanitized via DOMPurify in preceding non-comment code
                    }
                }

                if rule.id == "INV-SEC-RAW-SQL" {
                    let t_lower = trimmed.to_lowercase();
                    let is_log_or_print = t_lower.starts_with("print(")
                        || t_lower.starts_with("logger.")
                        || t_lower.starts_with("logging.")
                        || t_lower.starts_with("log.")
                        || t_lower.starts_with("console.log(")
                        || t_lower.starts_with("println!(")
                        || t_lower.contains("select returned ");
                    if is_log_or_print {
                        continue;
                    }
                    if has_sql_table_allowlist && trimmed.contains("{table}") && !trimmed.contains("WHERE") {
                        continue; // Fixed allow-list table identifier interpolation
                    }
                }

                if rule.id == "INV-SEC-HARDCODED-SECRET" {
                    let upper = trimmed.to_ascii_uppercase();
                    let is_placeholder_or_header = upper.contains("_HEADER")
                        || upper.contains("YOUR_API_KEY")
                        || upper.contains("REPLACE_ME")
                        || upper.contains("X-INTERNAL-");
                    if is_placeholder_or_header
                        && !trimmed.contains("AKIA")
                        && !trimmed.contains("ghp_")
                        && !trimmed.contains("github_pat_")
                        && !trimmed.contains("sk-")
                        && !trimmed.contains("eyJ")
                    {
                        continue;
                    }
                }

                let win_start = idx.saturating_sub(12);
                let win_end = (idx + 12).min(code_lines.len().saturating_sub(1));

                if rule.id == "INV-SEC-PATH-TRAVERSAL" {
                    let local_has_canon = code_lines[win_start..=win_end].iter().any(|cl| {
                        let l = cl.to_lowercase();
                        l.contains("canonicalize(")
                            || l.contains("validate_safe_path(")
                            || l.contains("realpath(")
                            || l.contains("filepath.clean(")
                    });
                    // Scope canonicalization guard strictly to +/-12 lines around the sink (still check pickle/yaml)
                    if local_has_canon
                        && !trimmed.contains("pickle")
                        && !trimmed.contains("marshal")
                        && !trimmed.contains("shelve")
                        && !trimmed.contains("yaml.load")
                    {
                        continue;
                    }
                }

                let local_has_ssrf_allowlist = if rule.id == "INV-SEC-SSRF-UNCHECKED" {
                    code_lines[win_start..=win_end].iter().any(|cl| {
                        let l = cl.to_lowercase();
                        l.contains("allowed_hosts")
                            || l.contains("allowlist")
                            || l.contains("whitelist")
                            || l.contains("validate_outbound_url")
                            || l.contains("is_private_or_restricted_ip")
                    })
                } else {
                    false
                };
                if rule.id == "INV-SEC-SSRF-UNCHECKED" && local_has_ssrf_allowlist {
                    continue;
                }

                let mut matched = regex.is_match(line);
                if !matched
                    && rule.id == "INV-SEC-RAW-SQL"
                    && idx >= sql_window_skip_until
                    && (trimmed.contains("format!(")
                        || trimmed.contains("fmt.Sprintf(")
                        || trimmed.contains(".execute(")
                        || trimmed.contains(".query(")
                        || trimmed.contains(".raw(")
                        || trimmed.contains("text("))
                {
                    let end_idx = (idx + 2).min(code_lines.len().saturating_sub(1));
                    let joined = code_lines[idx..=end_idx].join(" ");
                    if regex.is_match(&joined) {
                        matched = true;
                        sql_window_skip_until = end_idx + 1;
                    }
                }

                if !matched
                    && rule.id == "INV-SEC-EVAL-EXEC"
                    && (trimmed.contains("Command::new(")
                        || trimmed.contains("exec.Command(")
                        || trimmed.contains("subprocess.")
                        || trimmed.contains("spawn("))
                {
                    let end_idx = (idx + 2).min(code_lines.len().saturating_sub(1));
                    let joined = code_lines[idx..=end_idx].join(" ");
                    if regex.is_match(&joined) {
                        matched = true;
                    }
                }

                if !matched
                    && rule.id == "INV-SEC-SSRF-UNCHECKED"
                    && has_untrusted_url_param
                    && !local_has_ssrf_allowlist
                {
                    let passes_literal_url = trimmed.contains("fetch(\"http")
                        || trimmed.contains("fetch('http")
                        || trimmed.contains("requests.get(\"http")
                        || trimmed.contains("requests.get('http")
                        || trimmed.contains("requests.post(\"http")
                        || trimmed.contains("requests.post('http")
                        || trimmed.contains("http.Get(\"http")
                        || trimmed.contains("reqwest::get(\"http");
                    if !passes_literal_url
                        && (trimmed.contains("requests.get(")
                            || trimmed.contains("requests.post(")
                            || trimmed.contains("fetch(")
                            || trimmed.contains("http.Get(")
                            || trimmed.contains("reqwest::get("))
                    {
                        matched = true;
                    }
                }

                if !matched && rule.id == "INV-ERR-SILENT-FAIL" {
                    let next_trimmed = code_lines.get(idx + 1).map(|s| s.trim()).unwrap_or("");
                    if (trimmed.starts_with("except")
                        && trimmed.ends_with(':')
                        && (next_trimmed == "pass" || next_trimmed == "..."))
                        || (trimmed.contains("catch")
                            && trimmed.ends_with('{')
                            && next_trimmed == "}")
                    {
                        matched = true;
                    }
                }

                if matched {
                    violations.push(InvariantViolation {
                        rule_id: rule.id.clone(),
                        rule_name: rule.name.clone(),
                        category: rule.category.clone(),
                        severity: rule.severity,
                        file_path: file_path.to_string(),
                        line_number: line_num,
                        line_snippet: trimmed.to_string(),
                        message: format!("Violated {}: {}", rule.name, rule.description),
                        remediation: rule.remediation.clone(),
                    });
                }
            }
        }

        let mut critical_count = 0;
        let mut high_count = 0;
        let mut medium_count = 0;
        let mut low_count = 0;

        for v in &violations {
            match v.severity {
                InvariantSeverity::Critical => critical_count += 1,
                InvariantSeverity::High => high_count += 1,
                InvariantSeverity::Medium => medium_count += 1,
                InvariantSeverity::Low => low_count += 1,
            }
        }

        let verdict = if critical_count > 0 || high_count > 0 {
            AuditVerdict::Block
        } else if medium_count > 0 || low_count > 0 {
            AuditVerdict::Advisory
        } else {
            AuditVerdict::Pass
        };

        CodeAuditReport {
            target: file_path.to_string(),
            total_lines_audited: total_lines,
            total_rules_evaluated: total_rules,
            violations_count: violations.len(),
            critical_count,
            high_count,
            medium_count,
            low_count,
            verdict,
            violations,
            execution_duration_ms: start.elapsed().as_secs_f64() * 1000.0,
        }
    }
}

/// Strips inline `/* ... */` blocks and trailing `//` / `--` / `#` comments while preserving string literals.
/// Returns `(cleaned_line, opened_unclosed_block_comment)`.
fn strip_inline_comments(
    line: &str,
    is_rust_file: bool,
    is_dash_comment_lang: bool,
    is_hash_comment_lang: bool,
) -> (String, bool) {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;
    let mut in_double = false;
    let mut in_single = false;
    let mut in_backtick = false;
    let mut opened_block_comment = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            let ch = line[i..].chars().next().unwrap();
            if ch == '\\' && i + 1 < bytes.len() {
                let next_ch = line[i + 1..].chars().next().unwrap();
                out.push(ch);
                out.push(next_ch);
                i += 1 + next_ch.len_utf8();
                continue;
            }
            if ch == '"' {
                in_double = false;
            }
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if in_single {
            let ch = line[i..].chars().next().unwrap();
            if ch == '\\' && i + 1 < bytes.len() {
                let next_ch = line[i + 1..].chars().next().unwrap();
                out.push(ch);
                out.push(next_ch);
                i += 1 + next_ch.len_utf8();
                continue;
            }
            if ch == '\'' {
                in_single = false;
            }
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if in_backtick {
            let ch = line[i..].chars().next().unwrap();
            if ch == '\\' && i + 1 < bytes.len() {
                let next_ch = line[i + 1..].chars().next().unwrap();
                out.push(ch);
                out.push(next_ch);
                i += 1 + next_ch.len_utf8();
                continue;
            }
            if ch == '`' {
                in_backtick = false;
            }
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }

        // Outside string literals: check for inline /* ... */ or line comments
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            if let Some(end_rel) = line[i + 2..].find("*/") {
                out.push(' ');
                i += 2 + end_rel + 2;
                continue;
            } else {
                opened_block_comment = true;
                break;
            }
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            break;
        }
        if is_dash_comment_lang && b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            break;
        }
        if is_hash_comment_lang && b == b'#' {
            break;
        }

        let ch = line[i..].chars().next().unwrap();
        if ch == '"' {
            in_double = true;
        } else if ch == '`' {
            in_backtick = true;
        } else if ch == '\'' {
            // In Rust, `'` starts a char literal only if closed within <=4 bytes; otherwise it's a lifetime (`'a`).
            if !is_rust_file || line[i + 1..].chars().take(4).any(|c| c == '\'') {
                in_single = true;
            }
        }
        out.push(ch);
        i += ch.len_utf8();
    }

    (out, opened_block_comment)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_multilang_vulnerabilities_and_hallucinated_apis() {
        let checker = CodeInvariantChecker::new();
        assert_eq!(checker.built_in_rules.len(), 13);

        let polyglot_code = r#"
// Rust SQLi + Hallucinated Option method + TLS bypass
let q = format!("SELECT * FROM users WHERE id = {}", user_id);
if opt.is_none_or_empty() { return; }
let client = reqwest::Client::builder().danger_accept_invalid_certs(true).build();
// C++ buffer overflow
strcpy(dest_buf, untrusted_input);
// TypeScript hallucinated JSON method + React XSS + inline block-comment prefix bypass
const parsed = JSON.tryParse(raw);
/* comment prefix */ eval(raw);
return <div dangerouslySetInnerHTML={{ __html: raw }} />;
// Python unsafe deserialization + hallucinated asyncio method
obj = pickle.loads(payload)
await asyncio.sleep_ms(100)
// Go SQLi + deprecated ioutil
query := fmt.Sprintf("SELECT * FROM accounts WHERE name = '%s'", name)
data, _ := ioutil.ReadFile(path)
// PowerShell injection
Invoke-Expression $userCmd
// Lean 4 unproved theorem escape
theorem kls_isoperimetric_bound : psi_n <= C := by
  sorry
"#;
        let report = checker.audit_code("src/polyglot_audit.rs", polyglot_code, None);
        assert_eq!(report.verdict, AuditVerdict::Block);
        let rule_ids: Vec<&str> = report.violations.iter().map(|v| v.rule_id.as_str()).collect();
        assert!(rule_ids.contains(&"INV-SEC-RAW-SQL"));
        assert!(rule_ids.contains(&"INV-TEMP-HALLUCINATED-API"));
        assert!(rule_ids.contains(&"INV-SEC-WEAK-CRYPTO-TLS"));
        assert!(rule_ids.contains(&"INV-SEC-MEMORY-UNSAFE"));
        assert!(rule_ids.contains(&"INV-SEC-EVAL-EXEC"));
        assert!(rule_ids.contains(&"INV-SEC-PATH-TRAVERSAL"));
        assert!(rule_ids.contains(&"INV-TEMP-DEPRECATED-LIB"));
        assert!(rule_ids.contains(&"INV-FORMAL-LEAN4-SOUNDNESS"));
    }
}
