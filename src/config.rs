use std::env;
use std::fs;
use std::path::PathBuf;
use crate::gateway::UpstreamServerConfig;

#[derive(Debug, Clone)]
pub struct Config {
    pub port: u16,
    pub db_path: String,
    pub log_level: String,
    pub servers: Vec<UpstreamServerConfig>,
    pub servers_path: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self::load()
    }
}

impl Config {
    pub fn load() -> Self {
        let port = env::var("CHRONOFACT_PORT")
            .or_else(|_| env::var("PORT"))
            .ok()
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(3030);

        let db_path = Self::discover_db_path();
        let log_level = env::var("RUST_LOG").unwrap_or_else(|_| "info".to_string());
        let servers_path = Self::discover_servers_path();

        let servers = if let Some(ref p) = servers_path {
            Self::load_servers_from_file(p).unwrap_or_default()
        } else {
            Vec::new()
        };

        Self {
            port,
            db_path,
            log_level,
            servers,
            servers_path,
        }
    }

    /// Cross-platform discovery for trusted `servers.json` configuration.
    /// Security invariant (`CRITICAL-CF-02`): NEVER auto-loads `./servers.json` or `../servers.json`
    /// from an untrusted current working directory (blocks arbitrary command execution when invoked in a cloned repo).
    pub fn discover_servers_path() -> Option<String> {
        if let Ok(path) = env::var("CHRONOFACT_SERVERS") {
            if !path.trim().is_empty() {
                return Some(path);
            }
        }

        let mut candidates = Vec::new();

        // 1. User home config directories (XDG / ~/.config / ~/.chronofact / %APPDATA%)
        if let Ok(xdg) = env::var("XDG_CONFIG_HOME") {
            if !xdg.trim().is_empty() {
                candidates.push(PathBuf::from(xdg).join("chronofact").join("servers.json"));
            }
        }
        if let Ok(home) = env::var("HOME") {
            if !home.trim().is_empty() {
                candidates.push(PathBuf::from(&home).join(".config").join("chronofact").join("servers.json"));
                candidates.push(PathBuf::from(&home).join(".chronofact").join("servers.json"));
            }
        }
        if let Ok(appdata) = env::var("APPDATA") {
            if !appdata.trim().is_empty() {
                candidates.push(PathBuf::from(appdata).join("chronofact").join("servers.json"));
            }
        }
        if let Ok(userprofile) = env::var("USERPROFILE") {
            if !userprofile.trim().is_empty() {
                candidates.push(PathBuf::from(userprofile).join(".chronofact").join("servers.json"));
            }
        }

        // 2. ChronoFact's own binary installation directory (`<exe_dir>/servers.json` or `<install_root>/servers.json` when launched from `<install_root>/bin/chronofact`)
        if let Ok(exe_path) = env::current_exe() {
            if let Some(bin_dir) = exe_path.parent() {
                candidates.push(bin_dir.join("servers.json"));
                if bin_dir.file_name().and_then(|n| n.to_str()) == Some("bin") {
                    if let Some(root_dir) = bin_dir.parent() {
                        candidates.push(root_dir.join("servers.json"));
                    }
                }
            }
        }

        for candidate in candidates {
            if candidate.is_file() {
                return Some(candidate.to_string_lossy().to_string());
            }
        }

        None
    }

    /// Cross-platform discovery for SQLite database path.
    /// Security & anti-bloat invariant (`CRITICAL-CF-03`): NEVER auto-loads `./chronofact_memory.db`
    /// or `../chronofact_memory.db` from an untrusted current working directory (blocks CWD dossier
    /// poisoning in cloned repos and stops littering project working trees with `.db`/`-wal` files).
    pub fn discover_db_path() -> String {
        if let Ok(path) = env::var("CHRONOFACT_DB").or_else(|_| env::var("CHRONOFACT_DB_PATH")) {
            let trimmed = path.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }

        let mut candidates = Vec::new();

        // 1. Trusted user data/home directories (`XDG_DATA_HOME`, `~/.local/share`, `~/.chronofact`, `%APPDATA%`, `%USERPROFILE%`)
        if let Ok(xdg) = env::var("XDG_DATA_HOME") {
            if !xdg.trim().is_empty() {
                candidates.push(PathBuf::from(xdg).join("chronofact").join("chronofact_memory.db"));
            }
        }
        if let Ok(home) = env::var("HOME") {
            if !home.trim().is_empty() {
                candidates.push(
                    PathBuf::from(&home)
                        .join(".local")
                        .join("share")
                        .join("chronofact")
                        .join("chronofact_memory.db"),
                );
                candidates.push(PathBuf::from(&home).join(".chronofact").join("chronofact_memory.db"));
            }
        }
        if let Ok(appdata) = env::var("APPDATA") {
            if !appdata.trim().is_empty() {
                candidates.push(PathBuf::from(appdata).join("chronofact").join("chronofact_memory.db"));
            }
        }
        if let Ok(userprofile) = env::var("USERPROFILE") {
            if !userprofile.trim().is_empty() {
                candidates.push(
                    PathBuf::from(userprofile)
                        .join(".chronofact")
                        .join("chronofact_memory.db"),
                );
            }
        }

        // 2. ChronoFact's own trusted binary installation root if an existing DB is already stored there
        if let Ok(exe_path) = env::current_exe() {
            if let Some(bin_dir) = exe_path.parent() {
                if bin_dir.file_name().and_then(|n| n.to_str()) == Some("bin") {
                    if let Some(root_dir) = bin_dir.parent() {
                        candidates.push(root_dir.join("chronofact_memory.db"));
                    }
                } else if bin_dir.file_name().and_then(|n| n.to_str()) != Some("deps") {
                    candidates.push(bin_dir.join("chronofact_memory.db"));
                }
            }
        }

        // 3. Legacy Windows installation root fallback (only if already present on disk)
        candidates.push(PathBuf::from("C:\\chronofact\\chronofact_memory.db"));

        for candidate in candidates {
            if candidate.is_file() {
                return candidate.to_string_lossy().to_string();
            }
        }

        // 4. Default creation location: isolated user home `~/.chronofact/chronofact_memory.db`
        if let Some(home_base) = env::var_os("USERPROFILE").or_else(|| env::var_os("HOME")) {
            let dir = PathBuf::from(home_base).join(".chronofact");
            let _ = fs::create_dir_all(&dir);
            return dir.join("chronofact_memory.db").to_string_lossy().to_string();
        }

        "chronofact_memory.db".to_string()
    }

    pub fn load_servers_from_file(path: &str) -> anyhow::Result<Vec<UpstreamServerConfig>> {
        let content = fs::read_to_string(path)?;
        let parsed: serde_json::Value = serde_json::from_str(&content)?;
        
        // Supports either {"servers": [...]} or direct array [...] or {"mcpServers": {"server_name": {...}}} (Claude/Cursor format)
        let mut list: Vec<UpstreamServerConfig> = if let Some(arr) = parsed.get("servers").and_then(|v| v.as_array()) {
            serde_json::from_value(serde_json::Value::Array(arr.clone()))?
        } else if let Some(arr) = parsed.as_array() {
            serde_json::from_value(serde_json::Value::Array(arr.clone()))?
        } else if let Some(mcp) = parsed.get("mcpServers").and_then(|v| v.as_object()) {
            let mut list = Vec::new();
            for (name, obj) in mcp {
                let cmd = obj.get("command").and_then(|c| c.as_str()).map(|s| s.to_string());
                let args = obj
                    .get("args")
                    .and_then(|a| a.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| x.as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or_default();
                let url = obj.get("url").and_then(|u| u.as_str()).map(|s| s.to_string());
                let env = obj
                    .get("env")
                    .and_then(|e| e.as_object())
                    .map(|map| {
                        map.iter()
                            .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                            .collect()
                    })
                    .unwrap_or_default();
                let headers = obj
                    .get("headers")
                    .and_then(|h| h.as_object())
                    .map(|map| {
                        map.iter()
                            .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                            .collect()
                    });

                list.push(UpstreamServerConfig {
                    name: name.clone(),
                    command: cmd,
                    args,
                    env,
                    url,
                    headers,
                    enabled: true,
                    handshake_timeout_secs: Some(15),
                    request_timeout_secs: Some(30),
                });
            }
            list
        } else {
            Vec::new()
        };

        // Expand ${VAR} and ${VAR:-default} environment variables across url, headers, env, args, command
        for cfg in list.iter_mut() {
            Self::expand_server_config(cfg);
        }

        Ok(list)
    }

    /// Expands environment variables in ${VAR}, ${VAR:-default}, or $VAR format
    pub fn expand_env_vars(input: &str) -> String {
        let mut result = String::with_capacity(input.len());
        let mut chars = input.chars().peekable();

        while let Some(ch) = chars.next() {
            if ch == '$' {
                if chars.peek() == Some(&'{') {
                    chars.next(); // consume '{'
                    let mut var_expr = String::new();
                    let mut closed = false;
                    for c in chars.by_ref() {
                        if c == '}' {
                            closed = true;
                            break;
                        }
                        var_expr.push(c);
                    }
                    if closed {
                        let (var_name, default_val) = match var_expr.split_once(":-") {
                            Some((k, d)) => (k.trim(), Some(d)),
                            None => (var_expr.trim(), None),
                        };
                        match env::var(var_name) {
                            Ok(val) if !val.is_empty() => {
                                result.push_str(&val);
                            }
                            _ => {
                                if let Some(d) = default_val {
                                    result.push_str(d);
                                }
                            }
                        }
                    } else {
                        result.push('$');
                        result.push('{');
                        result.push_str(&var_expr);
                    }
                } else if chars.peek().map(|c| c.is_ascii_alphabetic() || *c == '_').unwrap_or(false) {
                    let mut var_name = String::new();
                    while let Some(&c) = chars.peek() {
                        if c.is_ascii_alphanumeric() || c == '_' {
                            var_name.push(c);
                            chars.next();
                        } else {
                            break;
                        }
                    }
                    if let Ok(val) = env::var(&var_name) {
                        result.push_str(&val);
                    }
                } else {
                    result.push(ch);
                }
            } else {
                result.push(ch);
            }
        }

        result
    }

    /// Expands environment variables in an UpstreamServerConfig
    pub fn expand_server_config(cfg: &mut UpstreamServerConfig) {
        if let Some(ref mut u) = cfg.url {
            *u = Self::expand_env_vars(u);
        }
        if let Some(ref mut h) = cfg.headers {
            for v in h.values_mut() {
                *v = Self::expand_env_vars(v);
            }
        }
        for v in cfg.env.values_mut() {
            *v = Self::expand_env_vars(v);
        }
        for a in cfg.args.iter_mut() {
            *a = Self::expand_env_vars(a);
        }
        if let Some(ref mut c) = cfg.command {
            *c = Self::expand_env_vars(c);
        }
    }
}
