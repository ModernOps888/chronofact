use super::protocol::{JsonRpcRequest, JsonRpcResponse};
use super::tools;
use crate::cost::{CostTracker, TfidfToolRouter, ToolCandidate, ToolResponseCache};
use crate::gateway::GatewayMultiplexer;
use crate::grounding::{ClaimExtractor, FactVerifier};
use crate::memory::{DriftEvent, EpistemicTrajectory, MemoryEngine, PostTrainingPair, ProjectEntity};
use crate::research::SearchEngine;
use crate::security::{ContentSanitizer, RateLimiter};
use crate::temporal::{HorizonCalculator, ModelRegistry, TemporalScanner};
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::io::{self, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::RwLock;

use std::collections::HashMap;

/// Shared stdout frame channel (set once by `run_stdio`) used for server-initiated notifications.
/// Held as a weak sender so it never keeps the writer alive after stdin closes (clean exit on EOF).
static STDOUT_NOTIFIER: std::sync::OnceLock<tokio::sync::mpsc::WeakUnboundedSender<String>> = std::sync::OnceLock::new();

/// Circuit breaker state tracking consecutive upstream timeouts and open/closed state.
#[derive(Debug, Clone, Default)]
pub struct GatewayCircuitBreaker {
    pub consecutive_timeouts: u32,
    pub tripped_at: Option<std::time::Instant>,
}

impl GatewayCircuitBreaker {
    pub fn is_open(&self, cooldown: std::time::Duration) -> bool {
        if let Some(tripped) = self.tripped_at {
            if tripped.elapsed() < cooldown {
                return true;
            }
        }
        false
    }

    pub fn record_success(&mut self) {
        self.consecutive_timeouts = 0;
        self.tripped_at = None;
    }

    pub fn record_timeout(&mut self, threshold: u32) -> bool {
        self.consecutive_timeouts += 1;
        if self.consecutive_timeouts >= threshold {
            self.tripped_at = Some(std::time::Instant::now());
            true
        } else {
            false
        }
    }
}

#[derive(Clone)]
pub struct McpServer {
    model_registry: Arc<ModelRegistry>,
    scanner: Arc<TemporalScanner>,
    searcher: Arc<SearchEngine>,
    extractor: Arc<ClaimExtractor>,
    verifier: Arc<FactVerifier>,
    memory: Arc<MemoryEngine>,
    tool_router: Arc<TfidfToolRouter>,
    tool_cache: Arc<ToolResponseCache>,
    cost_tracker: Arc<CostTracker>,
    sanitizer: Arc<ContentSanitizer>,
    rate_limiter: Arc<RateLimiter>,
    gateway: Option<Arc<RwLock<GatewayMultiplexer>>>,
    circuit_breakers: Arc<RwLock<HashMap<String, GatewayCircuitBreaker>>>,
}

impl McpServer {
    pub fn new(memory: Arc<MemoryEngine>) -> Self {
        Self::with_gateway(memory, None)
    }

    pub fn with_gateway(
        memory: Arc<MemoryEngine>,
        gateway: Option<Arc<RwLock<GatewayMultiplexer>>>,
    ) -> Self {
        Self {
            model_registry: Arc::new(ModelRegistry::new()),
            scanner: Arc::new(TemporalScanner::new()),
            searcher: Arc::new(SearchEngine::new()),
            extractor: Arc::new(ClaimExtractor::new()),
            verifier: Arc::new(FactVerifier::new()),
            memory,
            tool_router: Arc::new(TfidfToolRouter::default().with_foundational_pins()),
            tool_cache: Arc::new(ToolResponseCache::default()),
            cost_tracker: Arc::new(CostTracker::default()),
            sanitizer: Arc::new(ContentSanitizer::new()),
            rate_limiter: Arc::new(RateLimiter::default()),
            gateway,
            circuit_breakers: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Construct an McpServer sharing the exact same AppState instances (tool_cache, cost_tracker,
    /// memory, router, gateway) as the co-hosted HTTP/SSE Cockpit API server.
    pub fn from_app_state(state: Arc<crate::proxy::AppState>) -> Self {
        Self {
            model_registry: state.model_registry.clone(),
            scanner: state.temporal_scanner.clone(),
            searcher: state.search_engine.clone(),
            extractor: state.claim_extractor.clone(),
            verifier: state.fact_verifier.clone(),
            memory: state.memory.clone(),
            tool_router: state.tool_router.clone(),
            tool_cache: state.tool_cache.clone(),
            cost_tracker: state.cost_tracker.clone(),
            sanitizer: state.sanitizer.clone(),
            rate_limiter: state.rate_limiter.clone(),
            gateway: state.gateway.clone(),
            circuit_breakers: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Build native + host ToolCandidates dynamically from `tools::list_tools()` schemas
    fn native_tool_candidates(include_host_tools: bool) -> Vec<ToolCandidate> {
        let mut candidates = Vec::new();
        let tools_val = tools::list_tools();
        if let Some(arr) = tools_val.get("tools").and_then(|t| t.as_array()) {
            for item in arr {
                let name = item.get("name").and_then(|n| n.as_str()).unwrap_or("");
                if name.is_empty() {
                    continue;
                }
                let desc = item.get("description").and_then(|d| d.as_str()).unwrap_or("");
                let server = if name.starts_with("gateway_") {
                    "chronofact-gateway"
                } else {
                    "chronofact"
                };
                let mut params = Vec::new();
                if let Some(props) = item
                    .get("inputSchema")
                    .and_then(|s| s.get("properties"))
                    .and_then(|p| p.as_object())
                {
                    for (key, prop_val) in props {
                        if let Some(pdesc) = prop_val.get("description").and_then(|d| d.as_str()) {
                            params.push(format!("{} {}", key, pdesc));
                        } else {
                            params.push(key.clone());
                        }
                    }
                }
                candidates.push(ToolCandidate::new(name, desc, server, params));
            }
        }

        if include_host_tools {
            candidates.extend(vec![
                ToolCandidate::new("spine_reality_audit", "Audits user prompt against 33 SPINE vertebrae for sycophancy traps, flattery bait, and credential intimidation", "spine", vec!["prompt".into(), "reality_level".into()]),
                ToolCandidate::new("spine_verify_pushback", "Evaluates aggressive user pushback under Thoracic T1/T4 to block unearned apologies and enforce technical proof", "spine", vec!["challenge_prompt".into(), "prior_assertion_verified".into()]),
                ToolCandidate::new("spine_adversarial_redteam", "Performs Lumbar/Sacral adversarial architecture red-teaming across scale, security, and failure modes", "spine", vec!["proposal".into(), "target_scale".into()]),
                ToolCandidate::new("spine_generate_gate_attestation", "Generates a cryptographic HMAC-SHA256 SPINE gate attestation binding reality audit and red-team verdicts", "spine", vec!["project_id".into(), "target_artifact".into()]),
                ToolCandidate::new("run_command", "Propose a command to run on behalf of the user in PowerShell shell", "antigravity", vec!["CommandLine".into(), "Cwd".into()]),
                ToolCandidate::new("view_file", "View the contents of a file from the local filesystem", "antigravity", vec!["AbsolutePath".into()]),
                ToolCandidate::new("replace_file_content", "Use this tool to edit an existing file with single contiguous replacement", "antigravity", vec!["TargetFile".into(), "TargetContent".into(), "ReplacementContent".into()]),
                ToolCandidate::new("write_to_file", "Use this tool to create new files or overwrite existing files", "antigravity", vec!["TargetFile".into(), "CodeContent".into()]),
                ToolCandidate::new("search_web", "Performs a web search for a given query and returns summary", "antigravity", vec!["query".into()]),
                ToolCandidate::new("read_url_content", "Fetch content from a URL via HTTP request", "antigravity", vec!["Url".into()]),
            ]);
        }

        candidates
    }

    pub async fn run_stdio(&self) -> io::Result<()> {
        const MAX_MCP_LINE_BYTES: u64 = 16 * 1024 * 1024;
        let stdin = tokio::io::stdin();
        let mut reader = BufReader::new(stdin);
        let mut buf = Vec::new();

        // Single ordered writer: concurrently executing requests each emit one complete frame, so
        // a slow `chronofact_ground_query` (web search) or `gateway_call_tool` (upstream, up to 60s)
        // never blocks a fast `chronofact_temporal_check` / `ping` queued behind it.
        let (out_tx, mut out_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let _ = STDOUT_NOTIFIER.set(out_tx.downgrade());
        let writer = tokio::spawn(async move {
            let mut stdout = tokio::io::stdout();
            while let Some(mut frame) = out_rx.recv().await {
                frame.push('\n');
                if stdout.write_all(frame.as_bytes()).await.is_err() {
                    break;
                }
                let _ = stdout.flush().await;
            }
        });
        let mut in_flight = tokio::task::JoinSet::new();
        let concurrency_sem = Arc::new(tokio::sync::Semaphore::new(64));

        loop {
            buf.clear();
            let bytes_read = match (&mut reader).take(MAX_MCP_LINE_BYTES).read_until(b'\n', &mut buf).await {
                Ok(n) => n,
                Err(e) => {
                    eprintln!("ChronoFact stdio read error: {}", e);
                    break;
                }
            };
            if bytes_read == 0 {
                break;
            }

            // Oversized frame: drain the rest of the line so the remainder is not parsed as new requests.
            if bytes_read as u64 >= MAX_MCP_LINE_BYTES && buf.last() != Some(&b'\n') {
                let mut sink = Vec::new();
                loop {
                    sink.clear();
                    match (&mut reader).take(MAX_MCP_LINE_BYTES).read_until(b'\n', &mut sink).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) if sink.last() == Some(&b'\n') => break,
                        Ok(_) => continue,
                    }
                }
                let err_resp = JsonRpcResponse::error(None, -32600, "Request frame exceeds 16 MB limit");
                if let Ok(out) = serde_json::to_string(&err_resp) {
                    let _ = out_tx.send(out);
                }
                continue;
            }

            let text = String::from_utf8_lossy(&buf);
            let trimmed = text.trim();
            if trimmed.is_empty() {
                continue;
            }

            let req: JsonRpcRequest = match serde_json::from_str(trimmed) {
                Ok(r) => r,
                Err(e) => {
                    let err_resp = JsonRpcResponse::error(None, -32700, &format!("Parse error: {}", e));
                    if let Ok(out) = serde_json::to_string(&err_resp) {
                        let _ = out_tx.send(out);
                    }
                    continue;
                }
            };

            while in_flight.try_join_next().is_some() {}
            let Ok(permit) = concurrency_sem.clone().acquire_owned().await else {
                break;
            };
            let server = self.clone();
            let tx = out_tx.clone();
            in_flight.spawn(async move {
                let _permit = permit;
                if let Some(r) = server.handle_request(req).await {
                    if let Ok(out) = serde_json::to_string(&r) {
                        let _ = tx.send(out);
                    }
                }
            });
        }

        while in_flight.join_next().await.is_some() {}
        drop(out_tx);
        let _ = writer.await;
        Ok(())
    }

    /// Emits `notifications/tools/list_changed` to the MCP client (no-op outside stdio mode).
    /// Used when upstream gateway servers finish connecting after the initial handshake.
    pub fn notify_tools_list_changed() {
        if let Some(tx) = STDOUT_NOTIFIER.get().and_then(|weak| weak.upgrade()) {
            let frame = json!({ "jsonrpc": "2.0", "method": "notifications/tools/list_changed" });
            let _ = tx.send(frame.to_string());
        }
    }

    pub async fn handle_request(&self, req: JsonRpcRequest) -> Option<JsonRpcResponse> {
        let id = req.id;
        match req.method.as_str() {
            "initialize" => {
                let client_proto = req.params.as_ref()
                    .and_then(|p| p.get("protocolVersion"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("2025-03-26");
                let proto = if client_proto == "2024-11-05" {
                    "2024-11-05"
                } else {
                    "2025-03-26"
                };
                let router_mode = std::env::var("CHRONOFACT_ROUTER_MODE")
                    .unwrap_or_else(|_| "passthrough".to_string())
                    .to_lowercase();
                let result = json!({
                    "protocolVersion": proto,
                    "capabilities": {
                        "tools": {},
                        "resources": {},
                        "prompts": {}
                    },
                    "serverInfo": {
                        "name": "chronofact",
                        "version": env!("CARGO_PKG_VERSION")
                    },
                    "instructions": format!(
                        "ChronoFact Epistemic Backbone & MCP Multiplexing Gateway (router_mode={}). Call chronofact_temporal_check first on technical queries, chronofact_verify_claims / chronofact_verify_code_invariants to audit claims and code, and gateway_find_tools + gateway_call_tool to discover and invoke upstream tools on demand.",
                        router_mode
                    )
                });
                Some(JsonRpcResponse::success(id, result))
            }
            "notifications/initialized" => None,
            "ping" => Some(JsonRpcResponse::success(id, json!({}))),
            "tools/list" => {
                let mut tools_data = tools::list_tools();
                let mode_override = req
                    .params
                    .as_ref()
                    .and_then(|p| p.get("router_mode"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_lowercase());
                let router_mode = mode_override.unwrap_or_else(|| {
                    std::env::var("CHRONOFACT_ROUTER_MODE")
                        .unwrap_or_else(|_| "passthrough".to_string())
                        .to_lowercase()
                });
                // In "metatool" mode (learned from MCPlex), upstream tools are hidden from tools/list
                // and discovered dynamically via gateway_find_tools + gateway_call_tool to eliminate schema bloat.
                if router_mode != "metatool" {
                    if let Some(ref gw) = self.gateway {
                        let gw_guard = gw.read().await;
                        let upstream = gw_guard.get_all_tools();
                        if let Some(arr) = tools_data.get_mut("tools").and_then(|v| v.as_array_mut()) {
                            for ut in upstream {
                                let schema = ut.definition.input_schema.unwrap_or_else(|| json!({"type": "object", "properties": {}}));
                                let mut tool_obj = json!({
                                    "name": ut.definition.name,
                                    "description": ut.definition.description.unwrap_or_else(|| format!("Upstream tool on server '{}'", ut.server_name)),
                                    "inputSchema": schema,
                                    "server": ut.server_name,
                                    "fqn": ut.fqn
                                });
                                if let Some(ref annotations) = ut.definition.annotations {
                                    tool_obj["annotations"] = annotations.clone();
                                }
                                arr.push(tool_obj);
                            }
                        }
                    }
                }
                Some(JsonRpcResponse::success(id, tools_data))
            }
            "tools/call" => {
                let params = req.params.unwrap_or(Value::Null);
                let tool_name = params.get("name").and_then(|n| n.as_str()).unwrap_or("");
                let args = params.get("arguments").cloned().unwrap_or(Value::Null);

                let is_native_cacheable = matches!(
                    tool_name,
                    "chronofact_temporal_check"
                        | "chronofact_verify_claims"
                        | "chronofact_verify_code_invariants"
                        | "chronofact_cost_optimize"
                );
                let cache_args = if tool_name == "chronofact_temporal_check" {
                    let mut obj = args.clone();
                    if let Some(map) = obj.as_object_mut() {
                        map.insert(
                            "_utc_date".to_string(),
                            json!(chrono::Utc::now().naive_utc().date().to_string()),
                        );
                    }
                    obj
                } else {
                    args.clone()
                };
                if is_native_cacheable {
                    if let Some(cached) = self.tool_cache.get(tool_name, &cache_args) {
                        let text = serde_json::to_string(&cached).unwrap_or_else(|_| cached.to_string());
                        return Some(JsonRpcResponse::success(
                            id,
                            json!({
                                "content": [{ "type": "text", "text": text }],
                                "isError": false
                            }),
                        ));
                    }
                }

                let tool_result = self.execute_tool(tool_name, &args).await;
                match tool_result {
                    Ok(val) => {
                        if is_native_cacheable {
                            self.tool_cache.put(tool_name, &cache_args, val.clone());
                        } else if tool_name == "chronofact_memory_save" {
                            self.tool_cache.invalidate_server("default");
                        }
                        let result_obj = if val.is_object() && val.get("content").and_then(|c| c.as_array()).is_some() {
                            val
                        } else {
                            json!({
                                "content": [
                                    {
                                        "type": "text",
                                        "text": serde_json::to_string(&val).unwrap_or_else(|_| val.to_string())
                                    }
                                ],
                                "isError": false
                            })
                        };
                        Some(JsonRpcResponse::success(id, result_obj))
                    }
                    Err(err_msg) => {
                        let err_obj = json!({
                            "content": [
                                {
                                    "type": "text",
                                    "text": format!("Error executing tool {}: {}", tool_name, err_msg)
                                }
                            ],
                            "isError": true
                        });
                        Some(JsonRpcResponse::success(id, err_obj))
                    }
                }
            }
            "resources/list" => {
                let resources = if let Some(ref gw) = self.gateway {
                    let gw_guard = gw.read().await;
                    gw_guard
                        .get_all_resources()
                        .into_iter()
                        .map(|r| {
                            json!({
                                "uri": r.definition.uri,
                                "name": r.definition.name,
                                "description": r.definition.description,
                                "mimeType": r.definition.mime_type,
                                "server": r.server_name,
                                "fqn": r.fqn
                            })
                        })
                        .collect::<Vec<_>>()
                } else {
                    Vec::new()
                };
                Some(JsonRpcResponse::success(id, json!({ "resources": resources })))
            }
            "resources/read" => {
                let params = req.params.unwrap_or(Value::Null);
                let uri = params.get("uri").and_then(|u| u.as_str()).unwrap_or("");
                if uri.is_empty() {
                    return Some(JsonRpcResponse::error(id, -32602, "Missing 'uri' parameter"));
                }
                if let Some(ref gw) = self.gateway {
                    // Release gw.read() BEFORE awaiting upstream network/stdio I/O
                    let target_res = {
                        let gw_guard = gw.read().await;
                        gw_guard.resolve_resource_read(uri)
                    };
                    let target = match target_res {
                        Ok(t) => t,
                        Err(e) => {
                            return Some(JsonRpcResponse::error(
                                id,
                                -32000,
                                &format!("Failed to read resource '{}': {}", uri, e),
                            ));
                        }
                    };
                    match tokio::time::timeout(std::time::Duration::from_secs(60), target.execute()).await {
                        Ok(Ok(val)) => {
                            let sanitized = self
                                .sanitizer
                                .sanitize_external_json(val, &format!("mcp-resource://{}", uri));
                            Some(JsonRpcResponse::success(id, sanitized))
                        }
                        Ok(Err(e)) => Some(JsonRpcResponse::error(
                            id,
                            -32000,
                            &format!("Failed to read resource '{}': {}", uri, e),
                        )),
                        Err(_) => Some(JsonRpcResponse::error(
                            id,
                            -32000,
                            &format!("Timed out reading upstream resource '{}'", uri),
                        )),
                    }
                } else {
                    Some(JsonRpcResponse::error(id, -32000, "Gateway subsystem not initialized"))
                }
            }
            "prompts/list" => {
                let prompts = if let Some(ref gw) = self.gateway {
                    let gw_guard = gw.read().await;
                    gw_guard
                        .get_all_prompts()
                        .into_iter()
                        .map(|p| {
                            json!({
                                "name": p.definition.name,
                                "description": p.definition.description,
                                "arguments": p.definition.arguments,
                                "server": p.server_name,
                                "fqn": p.fqn
                            })
                        })
                        .collect::<Vec<_>>()
                } else {
                    Vec::new()
                };
                Some(JsonRpcResponse::success(id, json!({ "prompts": prompts })))
            }
            "prompts/get" => {
                let params = req.params.unwrap_or(Value::Null);
                let name = params.get("name").and_then(|n| n.as_str()).unwrap_or("");
                if name.is_empty() {
                    return Some(JsonRpcResponse::error(id, -32602, "Missing 'name' parameter"));
                }
                let arguments = params.get("arguments").cloned();
                if let Some(ref gw) = self.gateway {
                    // Release gw.read() BEFORE awaiting upstream network/stdio I/O
                    let target_res = {
                        let gw_guard = gw.read().await;
                        gw_guard.resolve_prompt_get(name, arguments)
                    };
                    let target = match target_res {
                        Ok(t) => t,
                        Err(e) => {
                            return Some(JsonRpcResponse::error(
                                id,
                                -32000,
                                &format!("Failed to get prompt '{}': {}", name, e),
                            ));
                        }
                    };
                    match tokio::time::timeout(std::time::Duration::from_secs(60), target.execute()).await {
                        Ok(Ok(val)) => {
                            let sanitized = self
                                .sanitizer
                                .sanitize_external_json(val, &format!("mcp-prompt://{}", name));
                            Some(JsonRpcResponse::success(id, sanitized))
                        }
                        Ok(Err(e)) => Some(JsonRpcResponse::error(
                            id,
                            -32000,
                            &format!("Failed to get prompt '{}': {}", name, e),
                        )),
                        Err(_) => Some(JsonRpcResponse::error(
                            id,
                            -32000,
                            &format!("Timed out fetching upstream prompt '{}'", name),
                        )),
                    }
                } else {
                    Some(JsonRpcResponse::error(id, -32000, "Gateway subsystem not initialized"))
                }
            }
            unknown => Some(JsonRpcResponse::error(
                id,
                -32601,
                &format!("Method '{}' not found", unknown),
            )),
        }
    }

    async fn execute_tool(&self, name: &str, args: &Value) -> Result<Value, String> {
        match name {
            "chronofact_temporal_check" => {
                let requested_model_id = args.get("model_id").and_then(|v| v.as_str()).unwrap_or("");
                let query = args
                    .get("query")
                    .or_else(|| args.get("prompt"))
                    .or_else(|| args.get("claim"))
                    .or_else(|| args.get("content"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let compact = args.get("compact").and_then(|v| v.as_bool()).unwrap_or(false);
                let scan = self.scanner.scan(query);

                // Dynamically detect model from prompt if not specified or if specific model query detected.
                // Prioritizes explicit model_id, then active 2026 models mentioned in comparison/migration queries,
                // before falling back to flagged outdated models so comparison queries are never hijacked.
                let q_lower = query.to_lowercase();
                let is_argon2_crypto = q_lower.contains("argon2");
                let is_datastax_astra = q_lower.contains("datastax")
                    || q_lower.contains("astra db")
                    || q_lower.contains("astradb");
                let is_gemini_argon_context = !is_argon2_crypto
                    && (q_lower.contains("gemini-4-argon")
                        || q_lower.contains("gemini 4 argon")
                        || (q_lower
                            .split(|c: char| !c.is_alphanumeric())
                            .any(|w| w == "argon")
                            && (q_lower.contains("gemini")
                                || q_lower.contains("google")
                                || q_lower.contains("deepmind")
                                || q_lower.contains("model")
                                || q_lower.contains("cutoff")
                                || q_lower.contains("freeze"))));
                let is_openai_astra = !is_datastax_astra
                    && (q_lower.contains("gpt-6.3-astra")
                        || q_lower.contains("gpt-6.2-astra")
                        || q_lower.contains("gpt-6-astra")
                        || q_lower.contains("gpt 6 astra")
                        || q_lower.contains("gpt-6 astra")
                        || q_lower.contains("astra-6")
                        || q_lower.contains("astra 6")
                        || q_lower.contains("astra6")
                        || q_lower.contains("astr-6")
                        || q_lower.contains("astr 6"));
                let effective_model_id = if !requested_model_id.is_empty()
                    && requested_model_id != "auto"
                    && requested_model_id != "default"
                {
                    requested_model_id
                } else if q_lower.contains("gpt-6.3") || q_lower.contains("astra-6.3") || q_lower.contains("astra 6.3") {
                    "gpt-6.3-astra"
                } else if q_lower.contains("gpt-6.2-astra") || q_lower.contains("astra 6.2") {
                    "gpt-6.2-astra"
                } else if is_openai_astra {
                    "gpt-6.3-astra"
                } else if q_lower.contains("sol-6")
                    || q_lower.contains("sol 6")
                    || q_lower.contains("sol-6.2")
                    || q_lower.contains("sol 6.2")
                    || q_lower.contains("sol-6.1")
                    || q_lower.contains("sol 6.1")
                {
                    "gpt-6.2-sol"
                } else if q_lower.contains("terra 6") || q_lower.contains("terra-6") {
                    "gpt-6.1-terra"
                } else if q_lower.contains("luna 6") || q_lower.contains("luna-6") {
                    "gpt-6-luna"
                } else if q_lower.contains("mythos 5") || q_lower.contains("mythos-5") {
                    "claude-mythos-5-2"
                } else if q_lower.contains("fable 5") || q_lower.contains("fable-5") {
                    "claude-fable-5-2"
                } else if q_lower.contains("opus 5") || q_lower.contains("opus-5") {
                    "claude-opus-5-5"
                } else if q_lower.contains("sonnet 5") || q_lower.contains("sonnet-5") {
                    "claude-sonnet-5-5"
                } else if q_lower.contains("haiku 5") || q_lower.contains("haiku-5") {
                    "claude-haiku-5-5"
                } else if q_lower.contains("grok 4") || q_lower.contains("grok-4") {
                    "grok-4-7"
                } else if q_lower.contains("deepseek-v4") || q_lower.contains("deepseek v4") {
                    "deepseek-v4-pro"
                } else if q_lower.contains("llama-4") || q_lower.contains("llama 4") {
                    "llama-4"
                } else if q_lower.contains("gemini-4-carbon") || q_lower.contains("gemini 4 carbon") {
                    "gemini-4-carbon"
                } else if q_lower.contains("gemini-4-neon") || q_lower.contains("gemini 4 neon") {
                    "gemini-4-neon"
                } else if q_lower.contains("gemini-4-hydrogen") || q_lower.contains("gemini 4 hydrogen") {
                    "gemini-4-hydrogen"
                } else if is_gemini_argon_context {
                    "gemini-4-argon"
                } else if q_lower.contains("gemini-4") || q_lower.contains("gemini 4") {
                    "gemini-4-carbon"
                } else if let Some(flagged) = scan.outdated_models_flagged.first() {
                    let f_lower = flagged.to_lowercase();
                    if f_lower.contains("3.5") || f_lower.contains("3-5") {
                        "claude-3-5-sonnet"
                    } else if f_lower.contains("3.7") || f_lower.contains("3-7") {
                        if f_lower.contains("gemini") {
                            "gemini-3.7-flash"
                        } else {
                            "claude-3-7-sonnet"
                        }
                    } else if f_lower.contains("3.6") || f_lower.contains("3-6") {
                        "gemini-3.6-flash"
                    } else if f_lower.contains("4.5") || f_lower.contains("4-5") {
                        "claude-sonnet-4-5"
                    } else if f_lower.contains("4.1") || f_lower.contains("4-1") {
                        "claude-opus-4-1"
                    } else if f_lower.contains("llama") {
                        "llama-3-3-70b"
                    } else if f_lower.contains("grok") {
                        "grok-3"
                    } else if f_lower.contains("gpt-5") || f_lower.contains("gpt 5") {
                        "gpt-5"
                    } else if f_lower.contains("o3-mini") {
                        "o3-mini"
                    } else if f_lower.contains("o4-mini") {
                        "o4-mini"
                    } else if f_lower.contains("o3") {
                        "o3"
                    } else if f_lower.contains("o1") {
                        "o1"
                    } else if f_lower.contains("gpt-4") || f_lower.contains("gpt 4") {
                        "gpt-4"
                    } else if f_lower.contains("gemini-2.5") || f_lower.contains("gemini 2.5") {
                        "gemini-2-5-pro"
                    } else if f_lower.contains("gemini-2") || f_lower.contains("gemini 2") {
                        "gemini-2-0-pro"
                    } else {
                        "gpt-6.3-astra"
                    }
                } else if q_lower.contains("claude-3-5")
                    || q_lower.contains("claude 3.5")
                    || q_lower.contains("sonnet 3.5")
                    || q_lower.contains("sonnet-3-5")
                {
                    "claude-3-5-sonnet"
                } else if q_lower.contains("claude-3-7")
                    || q_lower.contains("claude 3.7")
                    || q_lower.contains("sonnet 3.7")
                    || q_lower.contains("sonnet-3-7")
                {
                    "claude-3-7-sonnet"
                } else if q_lower.contains("claude-sonnet-4-5")
                    || q_lower.contains("claude-sonnet-4.5")
                    || q_lower.contains("claude sonnet 4.5")
                    || q_lower.contains("sonnet-4-5")
                    || q_lower.contains("sonnet 4.5")
                {
                    "claude-sonnet-4-5"
                } else if q_lower.contains("gemini-3.6-flash")
                    || q_lower.contains("gemini-3-6-flash")
                    || q_lower.contains("gemini 3.6")
                {
                    "gemini-3.6-flash"
                } else if q_lower.contains("gemini-3.7-flash")
                    || q_lower.contains("gemini-3-7-flash")
                    || q_lower.contains("gemini 3.7")
                {
                    "gemini-3.7-flash"
                } else if q_lower.contains("llama-3.3")
                    || q_lower.contains("llama-3-3")
                    || q_lower.contains("llama 3.3")
                {
                    "llama-3-3-70b"
                } else if q_lower.contains("grok-3") || q_lower.contains("grok 3") {
                    "grok-3"
                } else if q_lower.contains("gpt-4") || q_lower.contains("gpt 4") {
                    "gpt-4"
                } else if q_lower.contains("gemini") {
                    "gemini-4-carbon"
                } else {
                    "gpt-6.3-astra"
                };

                let model = self.model_registry.lookup(effective_model_id);
                let today = chrono::Utc::now().naive_utc().date();
                let analysis = HorizonCalculator::evaluate(&model, &scan, today);

                let intervention_type = if analysis.is_model_outdated_or_retired {
                    "OUTDATED_MODEL_INTERCEPTED"
                } else if !analysis.outdated_warnings.is_empty() {
                    "CONTRADICTION_FLAGGED"
                } else if analysis.requires_grounding {
                    "MANDATORY_CALIBRATION_INTERCEPTION"
                } else {
                    "TEMPORAL_MONITOR"
                };

                let outdated_topics = if !analysis.outdated_warnings.is_empty() {
                    analysis.outdated_warnings.join(" | ")
                } else if !scan.detected_entities.is_empty() {
                    format!("{}: {}", scan.detected_entities.join(", "), scan.temporal_keywords.join(", "))
                } else {
                    "Knowledge cutoff calibration scan".to_string()
                };

                let ground_truth = if let Some(ref repl) = analysis.recommended_replacement {
                    format!("Flagged model '{}' replaced by verified 2026 active standard: {}", model.display_name, repl)
                } else {
                    format!(
                        "Model {} cutoff {} (Freeze {}). Pre-release freeze lag: {} days. Grounding mandatory: {}",
                        model.display_name, model.official_knowledge_cutoff, model.estimated_training_freeze, analysis.days_post_freeze, analysis.requires_grounding
                    )
                };

                // Live recording for Antigravity / IDE session (redact secrets before SQLite persistence)
                let safe_query = crate::security::redact_secrets(query);
                let drift_event = DriftEvent {
                    id: 0,
                    timestamp: chrono::Utc::now().to_rfc3339(),
                    project_id: "antigravity-ide".to_string(),
                    model_id: model.model_id.clone(),
                    query: safe_query,
                    days_post_freeze: analysis.days_post_freeze,
                    temporal_risk_score: analysis.temporal_risk_score,
                    outdated_topics_caught: outdated_topics,
                    intervention_type: intervention_type.to_string(),
                    ground_truth_retrieved: ground_truth,
                };
                let _ = self
                    .memory
                    .run_blocking(move |mem| mem.record_drift_event(&drift_event))
                    .await;

                if compact && !analysis.is_model_outdated_or_retired && analysis.outdated_warnings.is_empty() {
                    let clean_risk = ((analysis.temporal_risk_score as f64) * 100.0).round() / 100.0;
                    Ok(json!({
                        "calibration_block": analysis.calibration_block,
                        "model_id": analysis.model_id,
                        "model_name": analysis.model_name,
                        "temporal_risk_score": clean_risk,
                        "requires_grounding": analysis.requires_grounding,
                        "is_model_outdated_or_retired": false
                    }))
                } else {
                    Ok(json!(analysis))
                }
            }
            "chronofact_ground_query" => {
                let query = args
                    .get("query")
                    .or_else(|| args.get("prompt"))
                    .and_then(|v| v.as_str())
                    .ok_or("Missing query")?;
                let max = (args.get("max_results").and_then(|v| v.as_u64()).unwrap_or(4) as usize).clamp(1, 20);

                let sources = self.searcher.search(query, max).await?;
                let safe_query = crate::security::redact_secrets(query);

                let drift_event = DriftEvent {
                    id: 0,
                    timestamp: chrono::Utc::now().to_rfc3339(),
                    project_id: "antigravity-ide".to_string(),
                    model_id: "grounding-engine".to_string(),
                    query: safe_query,
                    days_post_freeze: 0,
                    temporal_risk_score: 0.75,
                    outdated_topics_caught: format!("Real-time search: {}", crate::security::redact_secrets(query)),
                    intervention_type: "WEB_RESEARCH_GROUNDING".to_string(),
                    ground_truth_retrieved: sources.iter().map(|s| s.title.clone()).collect::<Vec<_>>().join(" | "),
                };
                let _ = self
                    .memory
                    .run_blocking(move |mem| mem.record_drift_event(&drift_event))
                    .await;

                Ok(json!({
                    "query": query,
                    "count": sources.len(),
                    "sources": sources
                }))
            }
            "chronofact_verify_claims" => {
                let raw_text_val = args
                    .get("response_text")
                    .or_else(|| args.get("claim"))
                    .or_else(|| args.get("claims"))
                    .or_else(|| args.get("statement"))
                    .or_else(|| args.get("statements"))
                    .or_else(|| args.get("assertion"))
                    .or_else(|| args.get("assertions"))
                    .or_else(|| args.get("text"))
                    .or_else(|| args.get("prompt"))
                    .or_else(|| args.get("content"))
                    .or_else(|| args.get("draft_response"))
                    .or_else(|| args.get("query"));

                let response_text_owned: String = match raw_text_val {
                    Some(v) if v.is_string() => v.as_str().unwrap_or_default().to_string(),
                    Some(v) if v.is_array() => {
                        let joined = v
                            .as_array()
                            .unwrap()
                            .iter()
                            .filter_map(|item| item.as_str())
                            .collect::<Vec<_>>()
                            .join("\n");
                        if joined.is_empty() {
                            return Err("Missing response_text".to_string());
                        }
                        joined
                    }
                    _ => return Err("Missing response_text".to_string()),
                };
                let response_text = response_text_owned.as_str();

                let raw_sources = args
                    .get("sources")
                    .or_else(|| args.get("grounding_sources"))
                    .or_else(|| args.get("evidence"));
                let sources: Vec<crate::research::SourceChunk> = if let Some(arr_val) = raw_sources {
                    if let Ok(parsed) = serde_json::from_value::<Vec<crate::research::SourceChunk>>(arr_val.clone()) {
                        parsed
                    } else if let Some(arr) = arr_val.as_array() {
                        arr.iter()
                            .enumerate()
                            .filter_map(|(idx, item)| {
                                if let Some(s) = item.as_str() {
                                    Some(crate::research::SourceChunk {
                                        id: format!("S{}", idx + 1),
                                        title: format!("Source {}", idx + 1),
                                        url: "mcp://inline-source".to_string(),
                                        content: s.to_string(),
                                        integrity_hash: String::new(),
                                        is_sanitized: true,
                                    })
                                } else if let Some(obj) = item.as_object() {
                                    let content = obj
                                        .get("content")
                                        .or_else(|| obj.get("text"))
                                        .or_else(|| obj.get("snippet"))
                                        .and_then(|v| v.as_str())?;
                                    let id = obj
                                        .get("id")
                                        .and_then(|v| v.as_str())
                                        .map(|s| s.to_string())
                                        .unwrap_or_else(|| format!("S{}", idx + 1));
                                    let title = obj
                                        .get("title")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("Inline Evidence")
                                        .to_string();
                                    let url = obj
                                        .get("url")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("mcp://inline-source")
                                        .to_string();
                                    Some(crate::research::SourceChunk {
                                        id,
                                        title,
                                        url,
                                        content: content.to_string(),
                                        integrity_hash: String::new(),
                                        is_sanitized: true,
                                    })
                                } else {
                                    None
                                }
                            })
                            .collect()
                    } else {
                        return Err("Invalid 'sources' schema (expected [{id,title,url,content}] or [string])".to_string());
                    }
                } else {
                    Vec::new()
                };

                let code_blocks = self.extractor.extract_fenced_code_blocks(response_text);
                let mut claims = self.extractor.extract_claims(response_text);
                if claims.is_empty() && code_blocks.is_empty() && !response_text.trim().is_empty() {
                    claims.push(crate::grounding::AtomicClaim {
                        id: "claim_1".to_string(),
                        statement: response_text.trim().to_string(),
                        category: crate::grounding::ClaimCategory::FactualAssertion,
                    });
                }
                let mut report = self.verifier.verify_claims(&claims, &sources);

                // Also audit any fenced code blocks present in the response using CodeInvariantChecker
                if !code_blocks.is_empty() {
                    let checker = crate::grounding::CodeInvariantChecker::new();
                    for (block_idx, (lang, code)) in code_blocks.iter().enumerate() {
                        let virtual_path = if lang.is_empty() {
                            format!("response_block_{}.txt", block_idx + 1)
                        } else {
                            format!("response_block_{}.{}", block_idx + 1, lang)
                        };
                        let code_audit = checker.audit_code(&virtual_path, code, None);
                        for v in code_audit.violations {
                            report.total_claims += 1;
                            report.contradicted_count += 1;
                            report.claims.push(crate::grounding::VerifiedClaim {
                                claim: crate::grounding::AtomicClaim {
                                    id: format!("code_inv_{}_{}", block_idx + 1, v.line_number),
                                    statement: v.line_snippet.clone(),
                                    category: crate::grounding::ClaimCategory::TechnicalApi,
                                },
                                status: crate::grounding::VerificationStatus::Contradicted,
                                confidence_score: Some(0.01),
                                matched_source_ids: vec![v.rule_id.clone()],
                                rationale: format!(
                                    "CODE INVARIANT VIOLATION [{} / {}]: {} Remediation: {}",
                                    v.rule_id,
                                    v.severity.as_str(),
                                    v.message,
                                    v.remediation
                                ),
                            });
                        }
                    }
                    if report.total_claims > 0 {
                        report.recompute_checked_risk();
                        report.hallucination_risk_index = report
                            .hallucination_risk_index
                            .map(|r| (r * 100.0).round() / 100.0);
                    }
                }

                let now_ts = chrono::Utc::now().to_rfc3339();
                let intervention = if report.contradicted_count > 0 {
                    "CONTRADICTION_INTERCEPTED".to_string()
                } else if report.hallucination_risk_index.is_none() {
                    // Nothing was checked (no sources, no invariant hit). The ledger column is a
                    // NOT NULL REAL, so 0.0 is stored and this intervention type marks it as no-evidence.
                    "CLAIM_VERIFICATION_NO_EVIDENCE".to_string()
                } else {
                    "CLAIM_VERIFICATION".to_string()
                };
                let ledger_risk = report.hallucination_risk_index.unwrap_or(0.0);

                let safe_response_text = crate::security::redact_secrets(response_text);
                let drift_event = DriftEvent {
                    id: 0,
                    timestamp: now_ts.clone(),
                    project_id: "antigravity-ide".to_string(),
                    model_id: "claim-verifier".to_string(),
                    query: safe_response_text.clone(),
                    days_post_freeze: 0,
                    temporal_risk_score: ledger_risk,
                    outdated_topics_caught: format!(
                        "Audited {} claims (Entailed: {}, Contradicted: {}, Unverified: {})",
                        report.total_claims, report.entailed_count, report.contradicted_count, report.unverified_count
                    ),
                    intervention_type: intervention.clone(),
                    ground_truth_retrieved: if report.contradicted_count > 0 {
                        format!("CONTRADICTION DETECTED: Hallucination risk {:.0}%", ledger_risk * 100.0)
                    } else if report.hallucination_risk_index.is_none() {
                        format!(
                            "No evidence: {} claims not checked (no grounding sources supplied, no invariant applied)",
                            report.total_claims
                        )
                    } else {
                        format!(
                            "Checked {} of {} claims (grounding sources available: {})",
                            report.checked_claims_count, report.total_claims, report.grounding_sources_available
                        )
                    },
                };
                // Persist full untruncated EpistemicTrajectory and KTO post-training pairs (secrets redacted) off the async runtime
                let verified_vec: Vec<_> = report
                    .claims
                    .iter()
                    .filter(|c| c.status == crate::grounding::VerificationStatus::Entailed)
                    .collect();
                let contradicted_vec: Vec<_> = report
                    .claims
                    .iter()
                    .filter(|c| c.status == crate::grounding::VerificationStatus::Contradicted)
                    .collect();
                let unverified_vec: Vec<_> = report
                    .claims
                    .iter()
                    .filter(|c| c.status == crate::grounding::VerificationStatus::Unverified)
                    .collect();

                let trajectory = EpistemicTrajectory {
                    id: 0,
                    timestamp: now_ts.clone(),
                    project_id: "antigravity-ide".to_string(),
                    model_id: "claim-verifier".to_string(),
                    query: safe_response_text.clone(),
                    draft_response: safe_response_text.clone(),
                    verified_claims_json: crate::security::redact_secrets(
                        &serde_json::to_string(&verified_vec).unwrap_or_else(|_| "[]".to_string()),
                    ),
                    contradicted_claims_json: crate::security::redact_secrets(
                        &serde_json::to_string(&contradicted_vec).unwrap_or_else(|_| "[]".to_string()),
                    ),
                    unverified_claims_json: crate::security::redact_secrets(
                        &serde_json::to_string(&unverified_vec).unwrap_or_else(|_| "[]".to_string()),
                    ),
                    source_evidence_json: crate::security::redact_secrets(
                        &serde_json::to_string(&sources).unwrap_or_else(|_| "[]".to_string()),
                    ),
                    hallucination_risk_index: ledger_risk,
                    intervention_type: intervention,
                };

                let evidence_summary = crate::security::redact_secrets(
                    &sources
                        .iter()
                        .map(|s| format!("[{}] {}: {}", s.id, s.title, s.content))
                        .collect::<Vec<_>>()
                        .join("\n"),
                );
                let mut kto_pairs: Vec<PostTrainingPair> = Vec::new();
                for vc in &report.claims {
                    let safe_stmt = crate::security::redact_secrets(&vc.claim.statement);
                    match vc.status {
                        crate::grounding::VerificationStatus::Entailed => {
                            kto_pairs.push(PostTrainingPair {
                                id: 0,
                                timestamp: now_ts.clone(),
                                project_id: "antigravity-ide".to_string(),
                                prompt: safe_response_text.clone(),
                                response: safe_stmt,
                                label: "desirable".to_string(),
                                kto_weight: 1.0,
                                source_evidence: if evidence_summary.is_empty() {
                                    vc.rationale.clone()
                                } else {
                                    evidence_summary.clone()
                                },
                                reward_score: vc.confidence_score.unwrap_or(0.0),
                            });
                        }
                        crate::grounding::VerificationStatus::Contradicted => {
                            kto_pairs.push(PostTrainingPair {
                                id: 0,
                                timestamp: now_ts.clone(),
                                project_id: "antigravity-ide".to_string(),
                                prompt: safe_response_text.clone(),
                                response: safe_stmt,
                                label: "undesirable".to_string(),
                                kto_weight: 2.25, // Kahneman-Tversky loss-aversion multiplier for hallucinations
                                source_evidence: if evidence_summary.is_empty() {
                                    vc.rationale.clone()
                                } else {
                                    evidence_summary.clone()
                                },
                                reward_score: -1.0,
                            });
                        }
                        crate::grounding::VerificationStatus::Unverified => {}
                    }
                }
                let _ = self
                    .memory
                    .run_blocking(move |mem| {
                        let _ = mem.record_drift_event(&drift_event);
                        let _ = mem.record_epistemic_trajectory(&trajectory);
                        for pair in &kto_pairs {
                            let _ = mem.record_post_training_pair(pair);
                        }
                        Ok(())
                    })
                    .await;

                Ok(json!(report))
            }
            "chronofact_memory_save" => {
                let mut effective_args = args.clone();
                if let Some(obj) = effective_args.as_object_mut() {
                    if !obj.contains_key("entity_name") {
                        for alias in ["key", "name", "title", "topic", "rule", "id", "subject"] {
                            if let Some(v) = obj.get(alias).cloned() {
                                obj.insert("entity_name".to_string(), v);
                                break;
                            }
                        }
                    }
                    if !obj.contains_key("definition") {
                        for alias in ["value", "claim", "content", "description", "summary", "decision", "fact", "text", "body"] {
                            if let Some(v) = obj.get(alias).cloned() {
                                obj.insert("definition".to_string(), v);
                                break;
                            }
                        }
                    }
                    let has_valid_name = obj
                        .get("entity_name")
                        .and_then(|v| v.as_str())
                        .map(|s| !s.trim().is_empty())
                        .unwrap_or(false);
                    let has_valid_def = obj
                        .get("definition")
                        .and_then(|v| v.as_str())
                        .map(|s| !s.trim().is_empty())
                        .unwrap_or(false);
                    if has_valid_name && has_valid_def {
                        if !obj.contains_key("project_id") {
                            obj.insert("project_id".to_string(), json!("antigravity-ide"));
                        }
                        if !obj.contains_key("entity_type") {
                            obj.insert("entity_type".to_string(), json!("ARCHITECTURE_RULE"));
                        }
                    }
                }
                // Report every missing/invalid required field at once (schema-driven).
                tools::validate_required_string_args("chronofact_memory_save", &effective_args)?;
                if !self.rate_limiter.acquire(1.0) {
                    return Err("Rate limit exceeded for chronofact_memory_save".to_string());
                }
                let field = |k: &str| effective_args.get(k).and_then(|v| v.as_str()).unwrap_or_default();
                let raw_name = field("entity_name");
                let raw_def = field("definition");
                if let Some(poison_rule) = ContentSanitizer::detect_semantic_memory_poison(raw_def)
                    .or_else(|| ContentSanitizer::detect_semantic_memory_poison(raw_name))
                {
                    return Err(format!(
                        "Memory anti-poisoning firewall rejected clean-label security contradiction: {}",
                        poison_rule
                    ));
                }
                let project_id = field("project_id").trim().to_string();
                let entity_name = self.sanitizer.sanitize_memory_field(raw_name, true);
                let entity_type_clean = self.sanitizer.sanitize_memory_field(field("entity_type"), true);
                let entity_type = if entity_type_clean.is_empty() {
                    "ARCHITECTURE_RULE".to_string()
                } else {
                    entity_type_clean
                };
                let definition = self.sanitizer.sanitize_memory_field(raw_def, false);
                if entity_name.is_empty() || definition.is_empty() {
                    return Err("entity_name and definition must be non-empty after sanitization".to_string());
                }
                let version_raw = effective_args.get("version").and_then(|v| v.as_str()).unwrap_or("1.0.0");
                let version_clean = self.sanitizer.sanitize_memory_field(version_raw, true);
                let version = if version_clean.is_empty() {
                    "1.0.0".to_string()
                } else {
                    version_clean
                };
                let supersedes_opt = effective_args
                    .get("supersedes")
                    .and_then(|v| v.as_str())
                    .map(|s| self.sanitizer.sanitize_memory_field(s, true))
                    .filter(|s| !s.is_empty());

                let entity = ProjectEntity {
                    id: format!("{}:{}", project_id, entity_name.to_lowercase().replace(' ', "_")),
                    project_id: project_id.clone(),
                    entity_name: entity_name.clone(),
                    entity_type: entity_type.clone(),
                    definition: definition.clone(),
                    version,
                    updated_at: chrono::Utc::now().to_rfc3339(),
                };
                let saved_id = entity.id.clone();

                let session_key = format!("mcp-session:{}", project_id);
                let superseded_count = self
                    .memory
                    .run_blocking(move |mem| {
                        let sup =
                            mem.upsert_entity_with_supersession(&entity, supersedes_opt.as_deref())?;
                        let _ = mem.record_event(
                            &session_key,
                            "MEMORY_RECORD",
                            &format!("Updated entity '{}' ({})", entity_name, entity_type),
                            Some(&definition),
                        );
                        Ok(sup)
                    })
                    .await
                    .map_err(|e| e.to_string())?;

                Ok(json!({
                    "status": "saved",
                    "entity_id": saved_id,
                    "superseded_count": superseded_count
                }))
            }
            "chronofact_memory_prune" => {
                let max_rows = args
                    .get("max_rows_per_table")
                    .and_then(|v| v.as_u64())
                    .map(|n| n as usize)
                    .unwrap_or(crate::memory::DEFAULT_MAX_TELEMETRY_ROWS);
                let project_id = args
                    .get("project_id")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let confirm_all_projects = args
                    .get("confirm_all_projects")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if project_id.is_none() && !confirm_all_projects {
                    return Err(
                        "Explicit non-empty 'project_id' is required for chronofact_memory_prune (or set 'confirm_all_projects': true to authorize global pruning across all projects)"
                            .to_string(),
                    );
                }
                let entity_id = args
                    .get("entity_id")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let stale_days = match args.get("stale_entity_days") {
                    None | Some(Value::Null) => None,
                    Some(v) => {
                        let Some(days) = v.as_i64() else {
                            return Err("Invalid 'stale_entity_days': must be a positive integer (> 0)".to_string());
                        };
                        if days <= 0 {
                            return Err(format!(
                                "Invalid 'stale_entity_days' ({}): must be a positive integer (> 0)",
                                days
                            ));
                        }
                        Some(days)
                    }
                };

                let report = self
                    .memory
                    .run_blocking(move |mem| {
                        mem.prune_maintenance(
                            max_rows,
                            project_id.as_deref(),
                            entity_id.as_deref(),
                            stale_days,
                        )
                    })
                    .await
                    .map_err(|e| format!("Memory retention prune error: {e}"))?;
                Ok(json!({ "status": "pruned", "report": report }))
            }
            "chronofact_memory_dossier" => {
                let project_id = args
                    .get("project_id")
                    .and_then(|v| v.as_str())
                    .ok_or("Missing project_id")?
                    .to_string();
                let query = args.get("query").and_then(|v| v.as_str()).map(str::to_string);
                let as_of = args.get("as_of").and_then(|v| v.as_str()).map(str::to_string);
                let dossier = self
                    .memory
                    .run_blocking(move |mem| {
                        mem.get_dossier_as_of(&project_id, query.as_deref(), as_of.as_deref())
                    })
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(json!(dossier))
            }
            "chronofact_query" => {
                let project_id = args.get("project_id").and_then(|v| v.as_str()).unwrap_or("default");
                let model_id = args.get("model_id").and_then(|v| v.as_str()).unwrap_or("gpt-6.3-astra");
                let query = args.get("query").and_then(|v| v.as_str()).ok_or("Missing query")?;
                let as_of_opt = args.get("as_of").and_then(|v| v.as_str()).map(str::to_string);

                // 1. Relevance-Gated Memory Dossier (Zero-Pollution + optional point-in-time as_of)
                let proj_owned = project_id.to_string();
                let query_owned = query.to_string();
                let dossier = self
                    .memory
                    .run_blocking(move |mem| {
                        mem.get_dossier_as_of(&proj_owned, Some(&query_owned), as_of_opt.as_deref())
                    })
                    .await
                    .map_err(|e| e.to_string())?;

                // 2. Temporal Horizon
                let model = self.model_registry.lookup(model_id);
                let scan = self.scanner.scan(query);
                let today = chrono::Utc::now().naive_utc().date();
                let horizon = HorizonCalculator::evaluate(&model, &scan, today);

                // 3. Search Grounding if necessary
                let sources = if horizon.requires_grounding {
                    let search_q = scan.search_query_suggestion.as_deref().unwrap_or(query);
                    self.searcher.search(search_q, 3).await.unwrap_or_default()
                } else {
                    Vec::new()
                };

                let safe_query = crate::security::redact_secrets(query);
                let drift_event = DriftEvent {
                    id: 0,
                    timestamp: chrono::Utc::now().to_rfc3339(),
                    project_id: format!("ide:{}", project_id),
                    model_id: model.model_id.clone(),
                    query: safe_query,
                    days_post_freeze: horizon.days_post_freeze,
                    temporal_risk_score: horizon.temporal_risk_score,
                    outdated_topics_caught: if scan.detected_entities.is_empty() {
                        "IDE Epistemic Query".to_string()
                    } else {
                        scan.detected_entities.join(", ")
                    },
                    intervention_type: if horizon.requires_grounding {
                        "ACTIVE_EPISTEMIC_GROUNDING".to_string()
                    } else {
                        "EPISTEMIC_PASS_THROUGH".to_string()
                    },
                    ground_truth_retrieved: if sources.is_empty() {
                        "Verified against invariant knowledge base".to_string()
                    } else {
                        sources.iter().map(|s| s.title.clone()).collect::<Vec<_>>().join(" | ")
                    },
                };
                let _ = self
                    .memory
                    .run_blocking(move |mem| mem.record_drift_event(&drift_event))
                    .await;

                let cache_optimized = CostTracker::assemble_cache_aligned_prompt_with_mode(
                    project_id,
                    &dossier.dossier_markdown,
                    "",
                    &horizon.calibration_block,
                    &sources.iter().map(|s| format!("{}: {}", s.title, s.content)).collect::<Vec<_>>().join("\n"),
                    query,
                    crate::cost::tracker::SessionMode::StatelessSingleShot,
                );

                Ok(json!({
                    "project_id": project_id,
                    "model": horizon.model_name,
                    "temporal_analysis": horizon,
                    "grounding_sources": sources,
                    "project_dossier": dossier,
                    "combined_system_context": format!("{}\n\n{}", dossier.dossier_markdown, horizon.calibration_block),
                    "cache_optimized_prompt": cache_optimized
                }))
            }
            "chronofact_cost_optimize" => {
                let query = args.get("query").and_then(|v| v.as_str()).ok_or("Missing query")?;
                let top_k = (args.get("top_k").and_then(|v| v.as_u64()).unwrap_or(4) as usize).clamp(1, 50);

                let mut candidate_tools = Self::native_tool_candidates(true);

                if let Some(ref gw) = self.gateway {
                    let gw_guard = gw.read().await;
                    candidate_tools.extend(gw_guard.to_tool_candidates());
                }

                let routing = self.tool_router.route(query, &candidate_tools, top_k, None);
                self.cost_tracker.record_savings(routing.pruned_tools, routing.tokens_saved);
                let cost_usd = (routing.tokens_saved as f64 * 0.000003 * 10000.0).round() / 10000.0;
                let safe_cost_query = crate::security::redact_secrets(query);
                let pruned_tools = routing.pruned_tools;
                let tokens_saved = routing.tokens_saved;
                let _ = self
                    .memory
                    .run_blocking(move |mem| {
                        mem.record_cost_event(&safe_cost_query, pruned_tools, tokens_saved, cost_usd)
                    })
                    .await;

                let cache_prefix = CostTracker::generate_cache_aligned_prefix("antigravity-ide");
                let schemas_json = serde_json::to_string_pretty(&routing.selected_tools).unwrap_or_default();
                let cache_optimized = CostTracker::assemble_cache_aligned_prompt_with_mode(
                    "antigravity-ide",
                    "You are an expert AI assistant operating under ChronoFact + SPINE invariants.",
                    &schemas_json,
                    "",
                    "",
                    query,
                    crate::cost::tracker::SessionMode::StatelessSingleShot,
                );

                Ok(json!({
                    "optimization": routing,
                    "prompt_cache_anchor": cache_prefix,
                    "cache_optimized_prompt": cache_optimized,
                    "estimated_savings": {
                        "tokens_saved": routing.tokens_saved,
                        "savings_percentage": routing.savings_percentage,
                        "basis": "Full ChronoFact + SPINE + Antigravity + connected Gateway candidate pool",
                        "recorded_to_ledger": true
                    }
                }))
            }
            "chronofact_cost_metrics" => {
                let (hits, misses, entries, _hit_rate) = self.tool_cache.stats();
                let db_totals = self
                    .memory
                    .run_blocking(|mem| mem.get_cost_totals())
                    .await
                    .unwrap_or((0, 0, 0, 0.0));
                let metrics = self.cost_tracker.get_metrics_with_db(db_totals, hits, misses, entries);
                Ok(json!(metrics))
            }
            "gateway_find_tools" => {
                let query = args.get("query").and_then(|v| v.as_str()).ok_or("Missing query")?;
                let top_k = (args.get("top_k").and_then(|v| v.as_u64()).unwrap_or(5) as usize).clamp(1, 50);

                let mut all_candidates = Self::native_tool_candidates(false);

                if let Some(ref gw) = self.gateway {
                    let gw_guard = gw.read().await;
                    all_candidates.extend(gw_guard.to_tool_candidates());
                }

                let routing = self.tool_router.route(query, &all_candidates, top_k, None);
                self.cost_tracker.record_savings(routing.pruned_tools, routing.tokens_saved);
                let cost_usd = (routing.tokens_saved as f64 * 0.000003 * 10000.0).round() / 10000.0;
                let safe_cost_query = crate::security::redact_secrets(query);
                let pruned_tools = routing.pruned_tools;
                let tokens_saved = routing.tokens_saved;
                let _ = self
                    .memory
                    .run_blocking(move |mem| {
                        mem.record_cost_event(&safe_cost_query, pruned_tools, tokens_saved, cost_usd)
                    })
                    .await;

                Ok(json!({
                    "query": query,
                    "matched_tools": routing.selected_tools,
                    "pruned_count": routing.pruned_tools,
                    "tokens_saved": routing.tokens_saved,
                    "savings_percentage": routing.savings_percentage
                }))
            }
            "gateway_list_servers" => {
                if let Some(ref gw) = self.gateway {
                    let gw_guard = gw.read().await;
                    Ok(json!(gw_guard.get_server_statuses()))
                } else {
                    Ok(json!([]))
                }
            }
            "gateway_call_tool" => {
                let tool_name = args.get("name").and_then(|v| v.as_str()).ok_or("Missing name")?;
                let tool_args = args.get("arguments").cloned().unwrap_or(json!({}));
                let verify_output = args.get("verify_output").and_then(|v| v.as_bool()).unwrap_or(true);
                let passthrough = args.get("passthrough").and_then(|v| v.as_bool()).unwrap_or(false);

                self.dispatch_upstream_tool(tool_name, &tool_args, verify_output, passthrough).await
            }
            "chronofact_verify_code_invariants" => {
                let file_path = args
                    .get("file_path")
                    .or_else(|| args.get("path"))
                    .or_else(|| args.get("target"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                let content = args
                    .get("content")
                    .or_else(|| args.get("code"))
                    .or_else(|| args.get("proposal"))
                    .and_then(|v| v.as_str())
                    .ok_or("Missing 'content' (or 'code'/'proposal')")?;
                let custom_rules: Option<Vec<crate::grounding::InvariantRule>> =
                    args.get("custom_rules").and_then(|v| serde_json::from_value(v.clone()).ok());

                let checker = crate::grounding::CodeInvariantChecker::new();
                let report = checker.audit_code(file_path, content, custom_rules.as_deref());

                let now_ts = chrono::Utc::now().to_rfc3339();
                let hri = if report.violations_count > 0 {
                    (1.0 - (1.0 - 0.38_f32).powi(report.violations_count as i32)).min(1.0)
                } else {
                    0.0
                };
                let safe_content = crate::security::redact_secrets(content);
                let safe_violations = serde_json::to_string(&report.violations)
                    .map(|s| crate::security::redact_secrets(&s))
                    .unwrap_or_else(|_| "[]".to_string());
                let traj = EpistemicTrajectory {
                    id: 0,
                    timestamp: now_ts.clone(),
                    project_id: "antigravity-ide".to_string(),
                    model_id: "code-invariant-gate".to_string(),
                    query: file_path.to_string(),
                    draft_response: safe_content.clone(),
                    verified_claims_json: "[]".to_string(),
                    contradicted_claims_json: safe_violations.clone(),
                    unverified_claims_json: "[]".to_string(),
                    source_evidence_json: "[]".to_string(),
                    hallucination_risk_index: hri,
                    intervention_type: if report.violations_count > 0 {
                        "CODE_INVARIANT_VIOLATION".to_string()
                    } else {
                        "CODE_INVARIANT_VERIFIED".to_string()
                    },
                };
                let pair = PostTrainingPair {
                    id: 0,
                    timestamp: now_ts,
                    project_id: "antigravity-ide".to_string(),
                    prompt: format!("Audit code invariants for {}", file_path),
                    response: safe_content,
                    label: if report.violations_count > 0 {
                        "undesirable".to_string()
                    } else {
                        "desirable".to_string()
                    },
                    kto_weight: if report.violations_count > 0 { 2.25 } else { 1.0 },
                    source_evidence: safe_violations,
                    reward_score: if report.violations_count > 0 { -1.0 } else { 1.0 },
                };
                let _ = self
                    .memory
                    .run_blocking(move |mem| {
                        let _ = mem.record_epistemic_trajectory(&traj);
                        let _ = mem.record_post_training_pair(&pair);
                        Ok(())
                    })
                    .await;

                Ok(json!(report))
            }
            "chronofact_attestation_generate" => {
                let project_id = args.get("project_id").and_then(|v| v.as_str()).unwrap_or("default");
                let file_path = args
                    .get("file_path")
                    .or_else(|| args.get("path"))
                    .or_else(|| args.get("target"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                let content = args
                    .get("content")
                    .or_else(|| args.get("code"))
                    .or_else(|| args.get("proposal"))
                    .and_then(|v| v.as_str())
                    .ok_or("Missing 'content' (or 'code'/'proposal')")?;
                if content.trim().is_empty() {
                    return Err("Cannot generate attestation for empty content (fail-closed policy)".to_string());
                }
                let default_today = chrono::Utc::now().naive_utc().date().to_string();
                let temporal_anchor = args.get("temporal_anchor").and_then(|v| v.as_str()).unwrap_or(&default_today);

                let checker = crate::grounding::CodeInvariantChecker::new();
                let report = checker.audit_code(file_path, content, None);
                let attestation = crate::grounding::AttestationEngine::create_attestation(
                    &report,
                    project_id,
                    content,
                    temporal_anchor,
                    None,
                );

                Ok(json!({
                    "attestation": attestation,
                    "report_summary": {
                        "verdict": report.verdict,
                        "violations_count": report.violations_count,
                        "critical_count": report.critical_count,
                        "high_count": report.high_count
                    }
                }))
            }
            "chronofact_expand_tool_palette" => {
                let query = args.get("query_or_category")
                    .or_else(|| args.get("query"))
                    .and_then(|v| v.as_str())
                    .ok_or("Missing 'query_or_category'")?;
                let top_k = (args.get("top_k").and_then(|v| v.as_u64()).unwrap_or(4) as usize).clamp(1, 50);

                let mut all_candidates = Self::native_tool_candidates(true);

                if let Some(ref gw) = self.gateway {
                    let gw_guard = gw.read().await;
                    all_candidates.extend(gw_guard.to_tool_candidates());
                }

                let routing = self.tool_router.route(query, &all_candidates, top_k, None);
                Ok(json!({
                    "expanded_tools": routing.selected_tools,
                    "count": routing.selected_tools.len(),
                    "query_or_category": query,
                    "recovery_status": "SUCCESS",
                    "instruction": "These tool schemas are now recovered and available for your current execution turn."
                }))
            }
            "chronofact_horizon_sync" => {
                let allowed_url = std::env::var(crate::temporal::registry::HORIZON_URL_ENV_VAR)
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| crate::temporal::DEFAULT_HORIZON_SYNC_URL.to_string());

                match args.get("url") {
                    None | Some(Value::Null) => {}
                    Some(Value::String(s)) => {
                        let caller_url = s.trim();
                        if !caller_url.is_empty() && caller_url != allowed_url {
                            return Err(format!(
                                "Security policy rejected caller-supplied horizon sync URL '{}' over MCP. Arbitrary remote URLs are forbidden via MCP; omit 'url' to use the operator-configured endpoint ('{}') or run 'chronofact horizon-sync --url <HTTPS_URL>' via local CLI.",
                                caller_url, allowed_url
                            ));
                        }
                    }
                    Some(_) => {
                        return Err("Invalid 'url' parameter: expected string".to_string());
                    }
                }

                let cache_path = crate::temporal::default_horizon_cache_path();
                let res = self
                    .model_registry
                    .sync_from_url(&allowed_url, Some(&cache_path))
                    .await?;
                Ok(json!(res))
            }
            other => {
                if let Some(ref gw) = self.gateway {
                    let gw_guard = gw.read().await;
                    if gw_guard.find_tool_server(other).is_some() {
                        drop(gw_guard);
                        return self.dispatch_upstream_tool(other, args, true, true).await;
                    }
                }
                Err(format!("Unknown tool: {}", other))
            }
        }
    }

    pub async fn dispatch_upstream_tool(
        &self,
        name: &str,
        args: &Value,
        verify_output: bool,
        passthrough: bool,
    ) -> Result<Value, String> {
        let gw = self.gateway.as_ref().ok_or("Gateway subsystem not initialized")?;

        // 1. Inbound Security Sanitization
        let args_str = args.to_string();
        let (has_threats, threats) = self.sanitizer.inspect_user_query(&args_str);
        if has_threats {
            return Err(format!("Security shield blocked dangerous tool call argument: {:?}", threats));
        }

        // 2. Read-Only Gating for Cache Check: only cache tools that declare readOnlyHint: true
        //    Skip local disk FS metadata probing whenever the upstream server is an HTTP transport.
        let (is_read_only, canonical_tool_name, server_name, is_http_upstream) = {
            let gw_guard = gw.read().await;
            let ro = gw_guard.get_tool_definition(name).map(|t| t.is_read_only()).unwrap_or(false);
            let srv = gw_guard.find_tool_server(name).unwrap_or_else(|| "default".to_string());
            let is_http = gw_guard.is_http_server(&srv);
            let canonical = if let Some(server) = gw_guard.find_tool_server(name) {
                let bare = name.split_once('/').map(|(_, b)| b).unwrap_or(name);
                format!("{}/{}", server, bare)
            } else {
                name.to_string()
            };
            (ro, canonical, srv, is_http)
        };

        if is_read_only {
            if let Some(cached) = self
                .tool_cache
                .get_with_fs_probe(&canonical_tool_name, args, !is_http_upstream)
            {
                let has_multimodal_content = cached
                    .get("content")
                    .and_then(|c| c.as_array())
                    .map(|arr| {
                        arr.iter().any(|item| {
                            matches!(
                                item.get("type").and_then(|t| t.as_str()),
                                Some("image") | Some("resource") | Some("audio")
                            )
                        })
                    })
                    .unwrap_or(false);
                if passthrough || has_multimodal_content {
                    return Ok(cached);
                } else {
                    return Ok(json!({
                        "result": cached,
                        "cache_hit": true,
                        "verified": true
                    }));
                }
            }
        }

        // Circuit breaker check: fail-fast if upstream server has tripped
        {
            let cb_guard = self.circuit_breakers.read().await;
            if let Some(cb) = cb_guard.get(&server_name) {
                if cb.is_open(std::time::Duration::from_secs(30)) {
                    return Err(format!(
                        "Gateway circuit breaker OPEN for server '{}' ({} consecutive timeouts). Requests throttled for 30s.",
                        server_name, cb.consecutive_timeouts
                    ));
                }
            }
        }

        // 3. Dispatch to Upstream Server (resolve target under ephemeral lock to avoid holding RwLock across network await)
        let target = {
            let gw_guard = gw.read().await;
            gw_guard.resolve_tool_execution(name, Some(args.clone()))
                .map_err(|e| format!("Failed to route tool '{}': {}", name, e))?
        };

        let exec_future = target.execute();
        let upstream_result = match tokio::time::timeout(std::time::Duration::from_secs(60), exec_future).await {
            Ok(Ok(res)) => {
                let mut cb_guard = self.circuit_breakers.write().await;
                if let Some(cb) = cb_guard.get_mut(&server_name) {
                    cb.record_success();
                }
                res
            }
            Ok(Err(e)) => {
                let err_str = e.to_string();
                let err_lower = err_str.to_lowercase();
                if err_lower.contains("timed out") || err_lower.contains("timeout") {
                    let mut cb_guard = self.circuit_breakers.write().await;
                    let cb = cb_guard.entry(server_name.clone()).or_default();
                    let tripped = cb.record_timeout(3);
                    if tripped {
                        return Err(format!(
                            "Upstream tool execution timed out ({}). Circuit breaker TRIPPED for server '{}' (3 consecutive timeouts).",
                            err_str, server_name
                        ));
                    }
                }
                return Err(format!("Upstream tool execution error: {}", err_str));
            }
            Err(_) => {
                let mut cb_guard = self.circuit_breakers.write().await;
                let cb = cb_guard.entry(server_name.clone()).or_default();
                let tripped = cb.record_timeout(3);
                if tripped {
                    return Err(format!(
                        "Upstream tool execution timed out after 60s. Circuit breaker TRIPPED for server '{}' (3 consecutive timeouts).",
                        server_name
                    ));
                } else {
                    return Err(format!(
                        "Upstream tool execution timed out after 60s on server '{}' (strike {}/3).",
                        server_name, cb.consecutive_timeouts
                    ));
                }
            }
        };

        // 4. Outbound Cognitive Epistemic Verification (Deterministic Policy Invariant Check)
        // Extract only text blocks when MCP content array is present so base64 image/resource payloads are never scanned as prose claims.
        let verification_info = if verify_output {
            let result_str = if let Some(content_arr) = upstream_result.get("content").and_then(|c| c.as_array()) {
                content_arr
                    .iter()
                    .filter(|item| item.get("type").and_then(|t| t.as_str()) == Some("text"))
                    .filter_map(|item| item.get("text").and_then(|t| t.as_str()))
                    .collect::<Vec<_>>()
                    .join("\n")
            } else {
                upstream_result.to_string()
            };
            let claims = self.extractor.extract_claims(&result_str);
            if !claims.is_empty() {
                // No sources here: hallucination_risk_index is computed over invariant-checked claims
                // only (0.0 if none contradicted) and is null when no claim could be checked.
                Some(self.verifier.verify_claims(&claims, &[]))
            } else {
                None
            }
        } else {
            None
        };

        // 4b. Sanitize upstream untrusted tool output against indirect prompt injection
        let sanitized_result = self
            .sanitizer
            .sanitize_external_json(upstream_result, &format!("mcp://{}", canonical_tool_name));

        // 5. Cache result for read-only tools, or invalidate cache for mutating tools
        if is_read_only {
            self.tool_cache.put_with_fs_probe(
                &canonical_tool_name,
                args,
                sanitized_result.clone(),
                !is_http_upstream,
            );
        } else {
            self.tool_cache.invalidate_server(&server_name);
            if !is_http_upstream {
                let tool_lower = name.to_lowercase();
                if tool_lower.contains("write")
                    || tool_lower.contains("edit")
                    || tool_lower.contains("replace")
                    || tool_lower.contains("modify")
                    || tool_lower.contains("delete")
                    || tool_lower.contains("remove")
                {
                    if let Some(path) = ToolResponseCache::extract_path(args) {
                        self.tool_cache.invalidate_path(&path);
                    } else {
                        self.tool_cache.invalidate_filesystem_entries();
                    }
                } else if tool_lower.contains("command")
                    || tool_lower.contains("exec")
                    || tool_lower.contains("run")
                    || tool_lower.contains("terminal")
                    || tool_lower.contains("shell")
                    || tool_lower.contains("bash")
                {
                    self.tool_cache.invalidate_filesystem_entries();
                }
            }
        }

        let has_multimodal_content = sanitized_result
            .get("content")
            .and_then(|c| c.as_array())
            .map(|arr| {
                arr.iter().any(|item| {
                    matches!(
                        item.get("type").and_then(|t| t.as_str()),
                        Some("image") | Some("resource") | Some("audio")
                    )
                })
            })
            .unwrap_or(false);

        if passthrough || has_multimodal_content {
            let mut out = sanitized_result;
            if let Some(ref ver) = verification_info {
                if let Some(obj) = out.as_object_mut() {
                    obj.insert("verification".to_string(), json!(ver));
                } else {
                    out = json!({
                        "result": out,
                        "verification": ver
                    });
                }
            }
            Ok(out)
        } else {
            Ok(json!({
                "result": sanitized_result,
                "cache_hit": false,
                "verification": verification_info
            }))
        }
    }
}

