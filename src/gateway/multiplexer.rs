use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;
use tracing::{info, warn};

use super::stdio::{DeathReceiver, DeathSender, StdioConnection};
use super::types::{
    PromptDefinition, RegisteredPrompt, RegisteredResource, RegisteredTool, ResourceDefinition,
    ToolDefinition, UpstreamServerConfig, UpstreamServerStatus,
};
use crate::cost::ToolCandidate;
use crate::security::{
    read_response_bytes_bounded, SafeSsrfDnsResolver, StaticGatewayDnsResolver,
};

/// Maximum upstream HTTP MCP response payload size (16 MiB; prevents chunked OOM DoS).
pub const MAX_UPSTREAM_HTTP_BYTES: usize = 16 * 1024 * 1024;

/// Returns true if a custom HTTP header name is forbidden on upstream MCP requests
/// (prevents request smuggling, Host spoofing, and MCP session fixation/hijacking).
pub fn is_forbidden_upstream_header(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return true;
    }
    matches!(
        trimmed.to_ascii_lowercase().as_str(),
        "host"
            | "content-length"
            | "transfer-encoding"
            | "mcp-session-id"
            | "connection"
            | "te"
            | "trailer"
            | "upgrade"
    )
}

/// Validates custom upstream HTTP headers against forbidden header names and CRLF injection.
pub fn validate_custom_headers(headers: &HashMap<String, String>) -> Result<(), String> {
    for (k, v) in headers {
        if is_forbidden_upstream_header(k) {
            return Err(format!(
                "Forbidden custom upstream HTTP header '{}' rejected by gateway security policy",
                k
            ));
        }
        if v.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return Err(format!(
                "Control characters / CRLF forbidden in custom upstream HTTP header '{}'",
                k
            ));
        }
    }
    Ok(())
}

/// Represents an upstream MCP server and its discovered capabilities
#[derive(Debug, Clone)]
pub struct UpstreamServer {
    pub name: String,
    pub config: UpstreamServerConfig,
    pub tools: Vec<ToolDefinition>,
    pub resources: Vec<ResourceDefinition>,
    pub prompts: Vec<PromptDefinition>,
    pub connected: bool,
}

#[derive(Clone)]
pub enum ToolExecutionTarget {
    Http {
        server_name: String,
        url: String,
        config: Box<UpstreamServerConfig>,
        bare_name: String,
        arguments: Option<serde_json::Value>,
        client: reqwest::Client,
        session_id: Option<String>,
        http_sessions: Arc<std::sync::RwLock<HashMap<String, String>>>,
    },
    Stdio {
        conn: Arc<StdioConnection>,
        bare_name: String,
        arguments: Option<serde_json::Value>,
    },
}

impl ToolExecutionTarget {
    pub async fn execute(self) -> anyhow::Result<serde_json::Value> {
        match self {
            ToolExecutionTarget::Http {
                server_name,
                url,
                config,
                bare_name,
                arguments,
                client,
                session_id: _,
                http_sessions,
            } => {
                let req_body = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": bare_name,
                        "arguments": arguments,
                    }
                });
                let body = execute_detached_mcp_http_request(
                    &server_name,
                    &url,
                    &config,
                    &req_body,
                    &client,
                    &http_sessions,
                )
                .await?;
                if let Some(res) = body.get("result") {
                    Ok(res.clone())
                } else if let Some(err) = body.get("error") {
                    Err(anyhow::anyhow!("Upstream error: {}", err))
                } else {
                    Err(anyhow::anyhow!(
                        "Invalid response from upstream HTTP server: {}",
                        body
                    ))
                }
            }
            ToolExecutionTarget::Stdio {
                conn,
                bare_name,
                arguments,
            } => {
                conn.send_request(
                    "tools/call",
                    serde_json::json!({
                        "name": bare_name,
                        "arguments": arguments,
                    }),
                )
                .await
            }
        }
    }
}

#[derive(Clone)]
pub enum ResourceReadTarget {
    Http {
        server_name: String,
        url: String,
        config: Box<UpstreamServerConfig>,
        bare_uri: String,
        client: reqwest::Client,
        http_sessions: Arc<std::sync::RwLock<HashMap<String, String>>>,
    },
    Stdio {
        conn: Arc<StdioConnection>,
        bare_uri: String,
    },
}

impl ResourceReadTarget {
    pub async fn execute(self) -> anyhow::Result<serde_json::Value> {
        match self {
            ResourceReadTarget::Http {
                server_name,
                url,
                config,
                bare_uri,
                client,
                http_sessions,
            } => {
                let req = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "resources/read",
                    "params": { "uri": bare_uri }
                });
                let resp = execute_detached_mcp_http_request(
                    &server_name,
                    &url,
                    &config,
                    &req,
                    &client,
                    &http_sessions,
                )
                .await?;
                resp.get("result")
                    .cloned()
                    .ok_or_else(|| anyhow::anyhow!("Resource read error: {:?}", resp.get("error")))
            }
            ResourceReadTarget::Stdio { conn, bare_uri } => {
                conn.send_request("resources/read", serde_json::json!({ "uri": bare_uri }))
                    .await
            }
        }
    }
}

#[derive(Clone)]
pub enum PromptGetTarget {
    Http {
        server_name: String,
        url: String,
        config: Box<UpstreamServerConfig>,
        bare_name: String,
        arguments: serde_json::Value,
        client: reqwest::Client,
        http_sessions: Arc<std::sync::RwLock<HashMap<String, String>>>,
    },
    Stdio {
        conn: Arc<StdioConnection>,
        bare_name: String,
        arguments: serde_json::Value,
    },
}

impl PromptGetTarget {
    pub async fn execute(self) -> anyhow::Result<serde_json::Value> {
        match self {
            PromptGetTarget::Http {
                server_name,
                url,
                config,
                bare_name,
                arguments,
                client,
                http_sessions,
            } => {
                let req = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "prompts/get",
                    "params": {
                        "name": bare_name,
                        "arguments": arguments
                    }
                });
                let resp = execute_detached_mcp_http_request(
                    &server_name,
                    &url,
                    &config,
                    &req,
                    &client,
                    &http_sessions,
                )
                .await?;
                resp.get("result")
                    .cloned()
                    .ok_or_else(|| anyhow::anyhow!("Prompt get error: {:?}", resp.get("error")))
            }
            PromptGetTarget::Stdio {
                conn,
                bare_name,
                arguments,
            } => {
                conn.send_request(
                    "prompts/get",
                    serde_json::json!({
                        "name": bare_name,
                        "arguments": arguments
                    }),
                )
                .await
            }
        }
    }
}

async fn execute_detached_mcp_http_request(
    server_name: &str,
    url: &str,
    config: &UpstreamServerConfig,
    payload: &serde_json::Value,
    client: &reqwest::Client,
    http_sessions: &Arc<std::sync::RwLock<HashMap<String, String>>>,
) -> anyhow::Result<serde_json::Value> {
    if let Some(ref headers) = config.headers {
        validate_custom_headers(headers).map_err(|e| anyhow::anyhow!(e))?;
    }

    let mut current_session = http_sessions
        .read()
        .ok()
        .and_then(|s| s.get(server_name).cloned());
    let mut attempts = 0;

    let method = payload.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let req_timeout = if method == "initialize" {
        Duration::from_secs(config.handshake_timeout_secs.unwrap_or(15))
    } else {
        Duration::from_secs(config.request_timeout_secs.unwrap_or(30))
    };

    loop {
        attempts += 1;
        let mut builder = client
            .post(url)
            .timeout(req_timeout)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json, text/event-stream")
            .header("MCP-Protocol-Version", "2025-03-26");

        if let Some(ref session_id) = current_session {
            builder = builder.header("Mcp-Session-Id", session_id);
        }

        if let Some(ref headers) = config.headers {
            for (k, v) in headers {
                if !is_forbidden_upstream_header(k) {
                    builder = builder.header(k, v);
                }
            }
        }

        let resp = builder.json(payload).send().await?;
        let status = resp.status();

        // Session recovery on 404: if 404 and we had a session ID, clear and re-initialize once
        if status == reqwest::StatusCode::NOT_FOUND
            && current_session.is_some()
            && attempts == 1
            && method != "initialize"
        {
            warn!(
                "Upstream server '{}' returned 404 for session {:?}. Session expired, re-initializing...",
                server_name, current_session
            );
            if let Ok(mut sessions) = http_sessions.write() {
                sessions.remove(server_name);
            }
            current_session = None;

            let init_req = serde_json::json!({
                "jsonrpc": "2.0",
                "id": 100,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {
                        "name": "chronofact-gateway",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }
            });

            let hs_timeout = Duration::from_secs(config.handshake_timeout_secs.unwrap_or(15));
            let mut init_builder = client
                .post(url)
                .timeout(hs_timeout)
                .header("Content-Type", "application/json")
                .header("Accept", "application/json, text/event-stream")
                .header("MCP-Protocol-Version", "2025-03-26");
            if let Some(ref headers) = config.headers {
                for (k, v) in headers {
                    if !is_forbidden_upstream_header(k) {
                        init_builder = init_builder.header(k, v);
                    }
                }
            }

            if let Ok(init_resp) = init_builder.json(&init_req).send().await {
                if init_resp.status().is_success() {
                    if let Some(sess_val) = init_resp.headers().get("mcp-session-id") {
                        if let Ok(sess_str) = sess_val.to_str() {
                            let new_sid = sess_str.trim().to_string();
                            current_session = Some(new_sid.clone());
                            if let Ok(mut sessions) = http_sessions.write() {
                                sessions.insert(server_name.to_string(), new_sid);
                            }
                        }
                    }

                    let notify_req = serde_json::json!({
                        "jsonrpc": "2.0",
                        "method": "notifications/initialized"
                    });
                    let mut notify_builder = client
                        .post(url)
                        .header("Content-Type", "application/json")
                        .header("MCP-Protocol-Version", "2025-03-26");
                    if let Some(ref sid) = current_session {
                        notify_builder = notify_builder.header("Mcp-Session-Id", sid);
                    }
                    if let Some(ref headers) = config.headers {
                        for (k, v) in headers {
                            if !is_forbidden_upstream_header(k) {
                                notify_builder = notify_builder.header(k, v);
                            }
                        }
                    }
                    let _ = notify_builder.json(&notify_req).send().await;

                    continue;
                }
            }
        }

        if let Some(sess_val) = resp.headers().get("mcp-session-id") {
            if let Ok(sess_str) = sess_val.to_str() {
                if let Ok(mut sessions) = http_sessions.write() {
                    sessions.insert(server_name.to_string(), sess_str.trim().to_string());
                }
            }
        }

        let content_type = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let body_bytes = read_response_bytes_bounded(resp, MAX_UPSTREAM_HTTP_BYTES)
            .await
            .map_err(|e| anyhow::anyhow!(e))?;
        let body_text = String::from_utf8_lossy(&body_bytes).into_owned();

        if !status.is_success() {
            return Err(anyhow::anyhow!(
                "Upstream HTTP server returned status {}: {}",
                status,
                body_text
            ));
        }

        return GatewayMultiplexer::parse_mcp_response(content_type.as_deref(), &body_text);
    }
}

/// The GatewayMultiplexer manages connections, indexing, and routing across multiple MCP servers
pub struct GatewayMultiplexer {
    servers: HashMap<String, UpstreamServer>,
    stdio_connections: HashMap<String, Arc<StdioConnection>>,
    /// tool_name or server/tool_name -> server_name
    tool_index: HashMap<String, String>,
    /// Tracks bare tool names that collided across 2+ servers so a 3rd server cannot re-claim the bare name
    collided_bare_names: std::collections::HashSet<String>,
    /// resource_uri or server/resource_uri -> server_name
    resource_index: HashMap<String, String>,
    /// prompt_name or server/prompt_name -> server_name
    prompt_index: HashMap<String, String>,
    all_tools: Vec<RegisteredTool>,
    all_resources: Vec<RegisteredResource>,
    all_prompts: Vec<RegisteredPrompt>,
    death_tx: DeathSender,
    http_client: reqwest::Client,
    untrusted_http_client: reqwest::Client,
    untrusted_dynamic_servers: std::collections::HashSet<String>,
    http_sessions: Arc<std::sync::RwLock<HashMap<String, String>>>,
}

impl GatewayMultiplexer {
    /// Create a new gateway multiplexer and initialize configured upstream servers
    pub async fn new(
        server_configs: &[UpstreamServerConfig],
    ) -> anyhow::Result<(Arc<RwLock<Self>>, DeathReceiver)> {
        let (death_tx, death_rx) = tokio::sync::mpsc::unbounded_channel();
        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(10))
            .pool_max_idle_per_host(64)
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(Arc::new(StaticGatewayDnsResolver))
            .build()?;
        let untrusted_http_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(10))
            .pool_max_idle_per_host(32)
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(Arc::new(SafeSsrfDnsResolver))
            .build()?;

        let mut multiplexer = Self {
            servers: HashMap::new(),
            stdio_connections: HashMap::new(),
            tool_index: HashMap::new(),
            collided_bare_names: std::collections::HashSet::new(),
            resource_index: HashMap::new(),
            prompt_index: HashMap::new(),
            all_tools: Vec::new(),
            all_resources: Vec::new(),
            all_prompts: Vec::new(),
            death_tx,
            http_client,
            untrusted_http_client,
            untrusted_dynamic_servers: std::collections::HashSet::new(),
            http_sessions: Arc::new(std::sync::RwLock::new(HashMap::new())),
        };

        for config in server_configs {
            if !config.enabled {
                info!("⏭️ Skipping disabled upstream server: {}", config.name);
                continue;
            }
            multiplexer.register_and_connect(config.clone()).await;
        }

        let locked = Arc::new(RwLock::new(multiplexer));
        Ok((locked, death_rx))
    }

    fn client_for_server(&self, server_name: &str) -> &reqwest::Client {
        if self.untrusted_dynamic_servers.contains(server_name) {
            &self.untrusted_http_client
        } else {
            &self.http_client
        }
    }

    pub fn is_http_server(&self, server_name: &str) -> bool {
        self.servers
            .get(server_name)
            .is_some_and(|s| s.config.url.is_some())
    }

    /// Register and connect to a single upstream server from trusted static config files
    pub async fn register_and_connect(&mut self, mut config: UpstreamServerConfig) {
        config.expand_env();
        let name = config.name.clone();
        self.untrusted_dynamic_servers.remove(&name);

        if let Some(ref hdrs) = config.headers {
            if let Err(e) = validate_custom_headers(hdrs) {
                warn!("Rejected upstream HTTP server '{}': {}", name, e);
                self.commit_discovered_server(config, Vec::new(), Vec::new(), Vec::new(), false);
                return;
            }
        }

        let (tools, resources, prompts, connected) = if let Some(ref url) = config.url {
            let parsed = url::Url::parse(url);
            let is_valid_static_http = match parsed {
                Ok(ref u) => {
                    let scheme_ok = matches!(u.scheme(), "http" | "https");
                    let host = u.host_str().unwrap_or("").to_ascii_lowercase();
                    let is_cloud_metadata = host == "169.254.169.254"
                        || host == "metadata.google.internal"
                        || host == "metadata.goog"
                        || host == "100.100.100.200";
                    let is_loopback = matches!(host.as_str(), "127.0.0.1" | "localhost" | "[::1]" | "::1");
                    scheme_ok && !is_cloud_metadata && (is_loopback || crate::SecurityValidator::validate_outbound_url(url).is_ok())
                }
                Err(_) => false,
            };
            if !is_valid_static_http {
                warn!("SSRF firewall blocked static HTTP server '{}': invalid scheme or restricted target {}", name, url);
                (Vec::new(), Vec::new(), Vec::new(), false)
            } else {
                self.discover_http_with_client(&config, &self.http_client).await
            }
        } else if config.command.is_some() {
            // Stdio transport
            let req_timeout = Duration::from_secs(config.request_timeout_secs.unwrap_or(30));
            let handshake_timeout = Duration::from_secs(config.handshake_timeout_secs.unwrap_or(15));
            self.discover_stdio(&config, req_timeout, handshake_timeout).await
        } else {
            warn!("Server '{}' lacks both 'command' and 'url' configuration", name);
            (Vec::new(), Vec::new(), Vec::new(), false)
        };

        self.commit_discovered_server(config, tools, resources, prompts, connected);
    }

    /// Discovers an HTTP upstream server WITHOUT calling `expand_env()` (safe for HTTP API callers)
    /// and pinned strictly to `SafeSsrfDnsResolver` (blocking loopback and private network DNS rebinding).
    pub async fn discover_http_untrusted(
        &self,
        config: &UpstreamServerConfig,
    ) -> (Vec<ToolDefinition>, Vec<ResourceDefinition>, Vec<PromptDefinition>, bool) {
        let Some(ref url) = config.url else {
            return (Vec::new(), Vec::new(), Vec::new(), false);
        };
        if let Some(ref hdrs) = config.headers {
            if let Err(e) = validate_custom_headers(hdrs) {
                warn!("Rejected untrusted HTTP server '{}': {}", config.name, e);
                return (Vec::new(), Vec::new(), Vec::new(), false);
            }
        }
        if let Err(e) = crate::SecurityValidator::validate_outbound_url(url) {
            warn!("SSRF firewall blocked untrusted HTTP server '{}': {}", config.name, e);
            return (Vec::new(), Vec::new(), Vec::new(), false);
        }
        self.discover_http_with_client(config, &self.untrusted_http_client).await
    }

    /// Commits a dynamically HTTP-registered upstream server and marks it untrusted so all subsequent
    /// `tools/call`, `resources/read`, and `prompts/get` dispatches remain pinned to `SafeSsrfDnsResolver`.
    pub fn commit_untrusted_discovered_server(
        &mut self,
        config: UpstreamServerConfig,
        tools: Vec<ToolDefinition>,
        resources: Vec<ResourceDefinition>,
        prompts: Vec<PromptDefinition>,
        connected: bool,
    ) {
        self.untrusted_dynamic_servers.insert(config.name.clone());
        self.commit_discovered_server(config, tools, resources, prompts, connected);
    }

    /// Commits already-discovered upstream metadata under a brief write lock.
    pub fn commit_discovered_server(
        &mut self,
        config: UpstreamServerConfig,
        tools: Vec<ToolDefinition>,
        resources: Vec<ResourceDefinition>,
        prompts: Vec<PromptDefinition>,
        connected: bool,
    ) {
        let name = config.name.clone();

        if connected {
            info!(
                "📡 Gateway connected to '{}': {} tools, {} resources, {} prompts",
                name,
                tools.len(),
                resources.len(),
                prompts.len()
            );
        } else {
            warn!("⚠️ Gateway failed connecting to '{}' - registered in disconnected state", name);
        }

        // Purge any pre-existing registrations for this server to prevent duplicate accumulation on reconnect
        self.all_tools.retain(|t| t.server_name != name);
        self.all_resources.retain(|r| r.server_name != name);
        self.all_prompts.retain(|p| p.server_name != name);
        self.tool_index.retain(|_, srv| srv != &name);
        self.resource_index.retain(|_, srv| srv != &name);
        self.prompt_index.retain(|_, srv| srv != &name);

        // Index tools with collision disambiguation (MCPlex FQN pattern)
        for tool in &tools {
            let registered = RegisteredTool::new(tool.clone(), &name);
            self.tool_index.insert(registered.fqn.clone(), name.clone());

            if self.collided_bare_names.contains(&tool.name) {
                warn!(
                    "⚠️ Tool collision: '{}' also registered by '{}' (already collided). Bare name remains disabled.",
                    tool.name, name
                );
            } else if let Some(existing_server) = self.tool_index.get(&tool.name) {
                if existing_server != &name {
                    warn!(
                        "⚠️ Tool collision: '{}' registered by both '{}' and '{}'. Ambiguous bare name removed (use FQN 'server/tool').",
                        tool.name, existing_server, name
                    );
                    self.tool_index.remove(&tool.name);
                    self.collided_bare_names.insert(tool.name.clone());
                }
            } else {
                self.tool_index.insert(tool.name.clone(), name.clone());
            }

            self.all_tools.push(registered);
        }

        // Index resources
        for res in &resources {
            let registered = RegisteredResource::new(res.clone(), &name);
            self.resource_index.insert(res.uri.clone(), name.clone());
            self.resource_index.insert(registered.fqn.clone(), name.clone());
            self.all_resources.push(registered);
        }

        // Index prompts
        for prompt in &prompts {
            let registered = RegisteredPrompt::new(prompt.clone(), &name);
            self.prompt_index.insert(prompt.name.clone(), name.clone());
            self.prompt_index.insert(registered.fqn.clone(), name.clone());
            self.all_prompts.push(registered);
        }

        self.servers.insert(
            name.clone(),
            UpstreamServer {
                name,
                config,
                tools,
                resources,
                prompts,
                connected,
            },
        );
    }

    /// Mark an upstream server as disconnected and purge its tools from routing
    pub fn mark_server_disconnected(&mut self, server_name: &str) -> usize {
        let server = match self.servers.get_mut(server_name) {
            Some(s) => s,
            None => return 0,
        };

        if !server.connected {
            return 0;
        }

        server.connected = false;
        let tool_count = server.tools.len();

        for tool in &server.tools {
            if self
                .tool_index
                .get(&tool.name)
                .is_some_and(|srv| srv == server_name)
            {
                self.tool_index.remove(&tool.name);
            }
            let fqn = format!("{}/{}", server_name, tool.name);
            self.tool_index.remove(&fqn);
        }

        for res in &server.resources {
            if self
                .resource_index
                .get(&res.uri)
                .is_some_and(|srv| srv == server_name)
            {
                self.resource_index.remove(&res.uri);
            }
            let fqn = format!("{}/{}", server_name, res.uri);
            self.resource_index.remove(&fqn);
        }

        for prompt in &server.prompts {
            if self
                .prompt_index
                .get(&prompt.name)
                .is_some_and(|srv| srv == server_name)
            {
                self.prompt_index.remove(&prompt.name);
            }
            let fqn = format!("{}/{}", server_name, prompt.name);
            self.prompt_index.remove(&fqn);
        }

        self.all_tools.retain(|t| t.server_name != server_name);
        self.all_resources.retain(|r| r.server_name != server_name);
        self.all_prompts.retain(|p| p.server_name != server_name);

        self.stdio_connections.remove(server_name);
        server.tools.clear();
        server.resources.clear();
        server.prompts.clear();

        warn!(
            "⚠️ Gateway: Server '{}' marked disconnected ({} tools unindexed)",
            server_name, tool_count
        );
        tool_count
    }

    /// Resolves tool execution target under ephemeral lock to avoid holding RwLock across network awaits
    pub fn resolve_tool_execution(
        &self,
        name_or_fqn: &str,
        arguments: Option<serde_json::Value>,
    ) -> anyhow::Result<ToolExecutionTarget> {
        let server_name = self
            .tool_index
            .get(name_or_fqn)
            .ok_or_else(|| anyhow::anyhow!("Tool '{}' not found in any connected server", name_or_fqn))?;

        let server = self
            .servers
            .get(server_name)
            .ok_or_else(|| anyhow::anyhow!("Server '{}' not registered", server_name))?;

        if !server.connected {
            return Err(anyhow::anyhow!("Server '{}' is not connected", server_name));
        }

        let bare_name = if let Some((_, bare)) = name_or_fqn.split_once('/') {
            bare.to_string()
        } else {
            name_or_fqn.to_string()
        };

        if let Some(ref url) = server.config.url {
            let session_id = self.get_http_session_id(server_name);
            Ok(ToolExecutionTarget::Http {
                server_name: server_name.clone(),
                url: url.clone(),
                config: Box::new(server.config.clone()),
                bare_name,
                arguments,
                client: self.client_for_server(server_name).clone(),
                session_id,
                http_sessions: Arc::clone(&self.http_sessions),
            })
        } else if let Some(conn) = self.stdio_connections.get(server_name) {
            Ok(ToolExecutionTarget::Stdio {
                conn: conn.clone(),
                bare_name,
                arguments,
            })
        } else {
            Err(anyhow::anyhow!("No active transport connection for '{}'", server_name))
        }
    }

    /// Dispatches a tool call to the owning upstream server
    pub async fn call_tool(
        &self,
        name_or_fqn: &str,
        arguments: Option<serde_json::Value>,
    ) -> anyhow::Result<serde_json::Value> {
        let target = self.resolve_tool_execution(name_or_fqn, arguments)?;
        target.execute().await
    }

    /// Resolves an upstream `resources/read` target under a short read lock so callers never hold `RwLock` across I/O.
    pub fn resolve_resource_read(&self, uri: &str) -> anyhow::Result<ResourceReadTarget> {
        let server_name = self
            .resource_index
            .get(uri)
            .ok_or_else(|| anyhow::anyhow!("Resource '{}' not found in any connected server", uri))?;

        let server = self
            .servers
            .get(server_name)
            .ok_or_else(|| anyhow::anyhow!("Server '{}' not registered", server_name))?;

        if !server.connected {
            return Err(anyhow::anyhow!("Server '{}' is not connected", server_name));
        }

        let prefix = format!("{}/", server_name);
        let bare_uri = uri.strip_prefix(&prefix).unwrap_or(uri).to_string();

        if let Some(ref url) = server.config.url {
            Ok(ResourceReadTarget::Http {
                server_name: server_name.clone(),
                url: url.clone(),
                config: Box::new(server.config.clone()),
                bare_uri,
                client: self.client_for_server(server_name).clone(),
                http_sessions: Arc::clone(&self.http_sessions),
            })
        } else if let Some(conn) = self.stdio_connections.get(server_name) {
            Ok(ResourceReadTarget::Stdio {
                conn: conn.clone(),
                bare_uri,
            })
        } else {
            Err(anyhow::anyhow!("No connection for server '{}'", server_name))
        }
    }

    /// Read an upstream resource
    pub async fn read_resource(&self, uri: &str) -> anyhow::Result<serde_json::Value> {
        let target = self.resolve_resource_read(uri)?;
        target.execute().await
    }

    /// Resolves an upstream `prompts/get` target under a short read lock so callers never hold `RwLock` across I/O.
    pub fn resolve_prompt_get(
        &self,
        name_or_fqn: &str,
        arguments: Option<serde_json::Value>,
    ) -> anyhow::Result<PromptGetTarget> {
        let server_name = self
            .prompt_index
            .get(name_or_fqn)
            .ok_or_else(|| anyhow::anyhow!("Prompt '{}' not found in any connected server", name_or_fqn))?;

        let server = self
            .servers
            .get(server_name)
            .ok_or_else(|| anyhow::anyhow!("Server '{}' not registered", server_name))?;

        if !server.connected {
            return Err(anyhow::anyhow!("Server '{}' is not connected", server_name));
        }

        let prefix = format!("{}/", server_name);
        let bare_name = name_or_fqn
            .strip_prefix(&prefix)
            .unwrap_or(name_or_fqn)
            .to_string();
        let args_val = arguments.unwrap_or_else(|| serde_json::json!({}));

        if let Some(ref url) = server.config.url {
            Ok(PromptGetTarget::Http {
                server_name: server_name.clone(),
                url: url.clone(),
                config: Box::new(server.config.clone()),
                bare_name,
                arguments: args_val,
                client: self.client_for_server(server_name).clone(),
                http_sessions: Arc::clone(&self.http_sessions),
            })
        } else if let Some(conn) = self.stdio_connections.get(server_name) {
            Ok(PromptGetTarget::Stdio {
                conn: conn.clone(),
                bare_name,
                arguments: args_val,
            })
        } else {
            Err(anyhow::anyhow!("No connection for server '{}'", server_name))
        }
    }

    /// Retrieve an upstream prompt by bare name or FQN (`server/prompt`)
    pub async fn get_prompt(
        &self,
        name_or_fqn: &str,
        arguments: Option<serde_json::Value>,
    ) -> anyhow::Result<serde_json::Value> {
        let target = self.resolve_prompt_get(name_or_fqn, arguments)?;
        target.execute().await
    }

    /// Get all registered upstream tools
    pub fn get_all_tools(&self) -> Vec<RegisteredTool> {
        self.all_tools.clone()
    }

    /// Get all registered upstream resources
    pub fn get_all_resources(&self) -> Vec<RegisteredResource> {
        self.all_resources.clone()
    }

    /// Get all registered upstream prompts
    pub fn get_all_prompts(&self) -> Vec<RegisteredPrompt> {
        self.all_prompts.clone()
    }

    /// Find server owning a tool
    pub fn find_tool_server(&self, name_or_fqn: &str) -> Option<String> {
        self.tool_index.get(name_or_fqn).cloned()
    }

    /// Look up the tool definition for a tool by name or FQN
    pub fn get_tool_definition(&self, name_or_fqn: &str) -> Option<&ToolDefinition> {
        let server_name = self.tool_index.get(name_or_fqn)?;
        let server = self.servers.get(server_name)?;
        let bare_name = if let Some((_, bare)) = name_or_fqn.split_once('/') {
            bare
        } else {
            name_or_fqn
        };
        server.tools.iter().find(|t| t.name == bare_name)
    }

    /// Clear cached HTTP session ID for an upstream server
    pub fn clear_http_session(&self, server_name: &str) {
        if let Ok(mut sessions) = self.http_sessions.write() {
            sessions.remove(server_name);
        }
    }

    /// Return status summary for all managed servers
    pub fn get_server_statuses(&self) -> Vec<UpstreamServerStatus> {
        self.servers
            .values()
            .map(|s| UpstreamServerStatus {
                name: s.name.clone(),
                connected: s.connected,
                transport: if s.config.url.is_some() {
                    "http".to_string()
                } else {
                    "stdio".to_string()
                },
                tools_count: s.tools.len(),
                resources_count: s.resources.len(),
                prompts_count: s.prompts.len(),
            })
            .collect()
    }

    /// Converts all upstream tools into ChronoFact ToolCandidates for TF-IDF prompt pruning
    pub fn to_tool_candidates(&self) -> Vec<ToolCandidate> {
        self.all_tools
            .iter()
            .map(|tool| {
                let mut params = Vec::new();
                if let Some(ref schema) = tool.definition.input_schema {
                    if let Some(props) = schema.get("properties").and_then(|p| p.as_object()) {
                        for (key, prop_val) in props {
                            if let Some(desc) = prop_val.get("description").and_then(|d| d.as_str()) {
                                params.push(format!("{} {}", key, desc));
                            } else {
                                params.push(key.clone());
                            }
                        }
                    }
                }

                ToolCandidate::new(
                    &tool.definition.name,
                    tool.definition.description.as_deref().unwrap_or(""),
                    &tool.server_name,
                    params,
                )
            })
            .collect()
    }

    // ── Internal discovery implementations ──

    async fn discover_stdio(
        &mut self,
        config: &UpstreamServerConfig,
        req_timeout: Duration,
        handshake_timeout: Duration,
    ) -> (Vec<ToolDefinition>, Vec<ResourceDefinition>, Vec<PromptDefinition>, bool) {
        match StdioConnection::connect(config, self.death_tx.clone(), req_timeout, handshake_timeout).await {
            Ok((conn, caps)) => {
                let has_tools = caps.get("tools").is_some();
                let has_resources = caps.get("resources").is_some();
                let has_prompts = caps.get("prompts").is_some();

                const MAX_PAGES: usize = 100;
                let mut tools = Vec::new();
                if has_tools {
                    let mut cursor: Option<String> = None;
                    let mut page = 0;
                    while page < MAX_PAGES {
                        page += 1;
                        let mut params = serde_json::Map::new();
                        if let Some(ref c) = cursor {
                            params.insert("cursor".to_string(), serde_json::Value::String(c.clone()));
                        }
                        let res: Result<serde_json::Value, _> = conn.send_request("tools/list", serde_json::Value::Object(params)).await;
                        if let Ok(val) = res {
                            if let Some(arr) = val.get("tools").and_then(|t| t.as_array()) {
                                for item in arr {
                                    if let Ok(t) = serde_json::from_value::<ToolDefinition>(item.clone()) {
                                        tools.push(t);
                                    }
                                }
                            }
                            let next = val.get("nextCursor").and_then(|c| c.as_str()).filter(|s| !s.is_empty()).map(|s| s.to_string());
                            if next.is_none() || next == cursor {
                                break;
                            }
                            cursor = next;
                        } else {
                            break;
                        }
                    }
                }

                let mut resources = Vec::new();
                if has_resources {
                    let mut cursor: Option<String> = None;
                    let mut page = 0;
                    while page < MAX_PAGES {
                        page += 1;
                        let mut params = serde_json::Map::new();
                        if let Some(ref c) = cursor {
                            params.insert("cursor".to_string(), serde_json::Value::String(c.clone()));
                        }
                        let res: Result<serde_json::Value, _> = conn.send_request("resources/list", serde_json::Value::Object(params)).await;
                        if let Ok(val) = res {
                            if let Some(arr) = val.get("resources").and_then(|r| r.as_array()) {
                                for item in arr {
                                    if let Ok(r) = serde_json::from_value::<ResourceDefinition>(item.clone()) {
                                        resources.push(r);
                                    }
                                }
                            }
                            let next = val.get("nextCursor").and_then(|c| c.as_str()).filter(|s| !s.is_empty()).map(|s| s.to_string());
                            if next.is_none() || next == cursor {
                                break;
                            }
                            cursor = next;
                        } else {
                            break;
                        }
                    }
                }

                let mut prompts = Vec::new();
                if has_prompts {
                    let mut cursor: Option<String> = None;
                    let mut page = 0;
                    while page < MAX_PAGES {
                        page += 1;
                        let mut params = serde_json::Map::new();
                        if let Some(ref c) = cursor {
                            params.insert("cursor".to_string(), serde_json::Value::String(c.clone()));
                        }
                        let res: Result<serde_json::Value, _> = conn.send_request("prompts/list", serde_json::Value::Object(params)).await;
                        if let Ok(val) = res {
                            if let Some(arr) = val.get("prompts").and_then(|p| p.as_array()) {
                                for item in arr {
                                    if let Ok(p) = serde_json::from_value::<PromptDefinition>(item.clone()) {
                                        prompts.push(p);
                                    }
                                }
                            }
                            let next = val.get("nextCursor").and_then(|c| c.as_str()).filter(|s| !s.is_empty()).map(|s| s.to_string());
                            if next.is_none() || next == cursor {
                                break;
                            }
                            cursor = next;
                        } else {
                            break;
                        }
                    }
                }

                self.stdio_connections.insert(config.name.clone(), Arc::new(conn));
                (tools, resources, prompts, true)
            }
            Err(e) => {
                warn!("Gateway: Failed to connect stdio server '{}': {}", config.name, e);
                (Vec::new(), Vec::new(), Vec::new(), false)
            }
        }
    }

    /// Retrieve active MCP session ID for an HTTP upstream server
    pub fn get_http_session_id(&self, server_name: &str) -> Option<String> {
        self.http_sessions.read().ok().and_then(|s| s.get(server_name).cloned())
    }

    /// Parse an MCP HTTP response, supporting both standard JSON and Streamable HTTP Server-Sent Events (SSE)
    pub fn parse_mcp_response(content_type: Option<&str>, body_text: &str) -> anyhow::Result<serde_json::Value> {
        let trimmed = body_text.trim();
        if trimmed.is_empty() {
            return Ok(serde_json::json!({}));
        }

        let is_sse = content_type
            .map(|ct| ct.to_lowercase().contains("text/event-stream"))
            .unwrap_or(false)
            || (!trimmed.starts_with('{') && !trimmed.starts_with('[') && trimmed.contains("data:"));

        if is_sse {
            Self::parse_sse_stream(trimmed)
        } else {
            serde_json::from_str(trimmed)
                .map_err(|e| anyhow::anyhow!("Failed to parse JSON response: {} (Body: {})", e, trimmed))
        }
    }

    /// Extract the JSON-RPC response object from an SSE stream
    pub fn parse_sse_stream(body_text: &str) -> anyhow::Result<serde_json::Value> {
        let mut last_candidate = None;

        // Standard SSE event boundary: double newline (\n\n or \r\n\r\n)
        let normalized = body_text.replace("\r\n", "\n");
        let chunks: Vec<&str> = normalized.split("\n\n").collect();
        for chunk in chunks {
            let mut data_lines = Vec::new();
            for line in chunk.lines() {
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix("data:") {
                    let payload = rest.trim_start();
                    if !payload.is_empty() && payload != "[DONE]" {
                        data_lines.push(payload);
                    }
                }
            }

            if !data_lines.is_empty() {
                let merged = data_lines.join("\n");
                if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&merged) {
                    if parsed.get("result").is_some() || parsed.get("error").is_some() {
                        return Ok(parsed);
                    }
                    last_candidate = Some(parsed);
                }
            }
        }

        if let Some(cand) = last_candidate {
            return Ok(cand);
        }

        // Fallback: search each line starting with data:
        for line in normalized.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("data:") {
                let payload = rest.trim_start();
                if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(payload) {
                    if parsed.get("result").is_some() || parsed.get("error").is_some() {
                        return Ok(parsed);
                    }
                    last_candidate = Some(parsed);
                }
            }
        }

        last_candidate.ok_or_else(|| anyhow::anyhow!("No valid JSON-RPC message found in SSE stream: {}", body_text))
    }

    /// Send a Streamable HTTP-compliant MCP request with session tracking, Accept headers, bounded reads, and auth
    pub async fn send_mcp_http_request(
        &self,
        server_name: &str,
        url: &str,
        config: &UpstreamServerConfig,
        payload: &serde_json::Value,
    ) -> anyhow::Result<serde_json::Value> {
        self.send_mcp_http_request_with_client(
            server_name,
            url,
            config,
            payload,
            self.client_for_server(server_name),
        )
        .await
    }

    async fn send_mcp_http_request_with_client(
        &self,
        server_name: &str,
        url: &str,
        config: &UpstreamServerConfig,
        payload: &serde_json::Value,
        client: &reqwest::Client,
    ) -> anyhow::Result<serde_json::Value> {
        execute_detached_mcp_http_request(
            server_name,
            url,
            config,
            payload,
            client,
            &self.http_sessions,
        )
        .await
    }

    async fn discover_http_with_client(
        &self,
        config: &UpstreamServerConfig,
        client: &reqwest::Client,
    ) -> (Vec<ToolDefinition>, Vec<ResourceDefinition>, Vec<PromptDefinition>, bool) {
        let url = match config.url.as_ref() {
            Some(u) => u,
            None => return (Vec::new(), Vec::new(), Vec::new(), false),
        };

        let init_req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {
                    "name": "chronofact-gateway",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }
        });

        let init_resp = match self
            .send_mcp_http_request_with_client(&config.name, url, config, &init_req, client)
            .await
        {
            Ok(j) => j,
            Err(e) => {
                warn!("Gateway: Failed to initialize HTTP server '{}': {}", config.name, e);
                return (Vec::new(), Vec::new(), Vec::new(), false);
            }
        };

        let caps = init_resp
            .get("result")
            .and_then(|r| r.get("capabilities"))
            .cloned()
            .unwrap_or_default();

        let notify_req = serde_json::json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        });
        let _ = self
            .send_mcp_http_request_with_client(&config.name, url, config, &notify_req, client)
            .await;

        let has_tools = caps.get("tools").is_some();
        let has_resources = caps.get("resources").is_some();
        let has_prompts = caps.get("prompts").is_some();

        const MAX_PAGES: usize = 100;
        let mut tools = Vec::new();
        if has_tools {
            let mut cursor: Option<String> = None;
            let mut req_id = 2;
            let mut page = 0;
            while page < MAX_PAGES {
                page += 1;
                let mut params = serde_json::Map::new();
                if let Some(ref c) = cursor {
                    params.insert("cursor".to_string(), serde_json::Value::String(c.clone()));
                }
                let req = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "tools/list",
                    "params": params
                });
                req_id += 1;
                match self
                    .send_mcp_http_request_with_client(&config.name, url, config, &req, client)
                    .await
                {
                    Ok(body) => {
                        if let Some(res) = body.get("result") {
                            if let Some(arr) = res.get("tools").and_then(|t| t.as_array()) {
                                for item in arr {
                                    if let Ok(t) = serde_json::from_value::<ToolDefinition>(item.clone()) {
                                        tools.push(t);
                                    }
                                }
                            }
                            let next = res.get("nextCursor").and_then(|c| c.as_str()).filter(|s| !s.is_empty()).map(|s| s.to_string());
                            if next.is_none() || next == cursor {
                                break;
                            }
                            cursor = next;
                        } else {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        }

        let mut resources = Vec::new();
        if has_resources {
            let mut cursor: Option<String> = None;
            let mut req_id = 100;
            let mut page = 0;
            while page < MAX_PAGES {
                page += 1;
                let mut params = serde_json::Map::new();
                if let Some(ref c) = cursor {
                    params.insert("cursor".to_string(), serde_json::Value::String(c.clone()));
                }
                let req = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "resources/list",
                    "params": params
                });
                req_id += 1;
                match self
                    .send_mcp_http_request_with_client(&config.name, url, config, &req, client)
                    .await
                {
                    Ok(body) => {
                        if let Some(res) = body.get("result") {
                            if let Some(arr) = res.get("resources").and_then(|r| r.as_array()) {
                                for item in arr {
                                    if let Ok(r) = serde_json::from_value::<ResourceDefinition>(item.clone()) {
                                        resources.push(r);
                                    }
                                }
                            }
                            let next = res.get("nextCursor").and_then(|c| c.as_str()).filter(|s| !s.is_empty()).map(|s| s.to_string());
                            if next.is_none() || next == cursor {
                                break;
                            }
                            cursor = next;
                        } else {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        }

        let mut prompts = Vec::new();
        if has_prompts {
            let mut cursor: Option<String> = None;
            let mut req_id = 200;
            let mut page = 0;
            while page < MAX_PAGES {
                page += 1;
                let mut params = serde_json::Map::new();
                if let Some(ref c) = cursor {
                    params.insert("cursor".to_string(), serde_json::Value::String(c.clone()));
                }
                let req = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "prompts/list",
                    "params": params
                });
                req_id += 1;
                match self
                    .send_mcp_http_request_with_client(&config.name, url, config, &req, client)
                    .await
                {
                    Ok(body) => {
                        if let Some(res) = body.get("result") {
                            if let Some(arr) = res.get("prompts").and_then(|p| p.as_array()) {
                                for item in arr {
                                    if let Ok(p) = serde_json::from_value::<PromptDefinition>(item.clone()) {
                                        prompts.push(p);
                                    }
                                }
                            }
                            let next = res.get("nextCursor").and_then(|c| c.as_str()).filter(|s| !s.is_empty()).map(|s| s.to_string());
                            if next.is_none() || next == cursor {
                                break;
                            }
                            cursor = next;
                        } else {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        }

        (tools, resources, prompts, true)
    }
}
