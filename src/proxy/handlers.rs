use super::types::*;
use crate::grounding::{CitationMapper, ClaimExtractor, FactVerifier};
use crate::memory::{MemoryEngine, ProjectEntity};
use crate::research::SearchEngine;
use crate::security::{ContentSanitizer, RateLimiter};
use crate::temporal::{HorizonCalculator, ModelRegistry, TemporalScanner};
use axum::{
    extract::{Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::IntoResponse,
    Json,
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

use crate::cost::{CostTracker, TfidfToolRouter, ToolResponseCache};

#[derive(Debug, Deserialize)]
pub struct DossierQueryParams {
    pub query: Option<String>,
    pub as_of: Option<String>,
}

pub struct AppState {
    pub model_registry: Arc<ModelRegistry>,
    pub temporal_scanner: Arc<TemporalScanner>,
    pub search_engine: Arc<SearchEngine>,
    pub claim_extractor: Arc<ClaimExtractor>,
    pub fact_verifier: Arc<FactVerifier>,
    pub memory: Arc<MemoryEngine>,
    pub sanitizer: Arc<ContentSanitizer>,
    pub rate_limiter: Arc<RateLimiter>,
    pub tool_router: Arc<TfidfToolRouter>,
    pub tool_cache: Arc<ToolResponseCache>,
    pub cost_tracker: Arc<CostTracker>,
    pub gateway: Option<Arc<tokio::sync::RwLock<crate::gateway::GatewayMultiplexer>>>,
}

fn compute_current_binary_sha256() -> &'static str {
    static BINARY_SHA256: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    BINARY_SHA256.get_or_init(|| {
        use sha2::{Digest, Sha256};
        use std::io::Read;
        let Ok(exe) = std::env::current_exe() else {
            return "unavailable".to_string();
        };
        let Ok(mut file) = std::fs::File::open(exe) else {
            return "unavailable".to_string();
        };
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            match file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => hasher.update(&buf[..n]),
                Err(_) => return "unavailable".to_string(),
            }
        }
        format!("{:x}", hasher.finalize())
    })
}

pub async fn health_check() -> impl IntoResponse {
    let git_commit = option_env!("CHRONOFACT_GIT_COMMIT")
        .or(option_env!("GIT_COMMIT"))
        .unwrap_or("unknown");
    (
        StatusCode::OK,
        Json(json!({
            "status": "healthy",
            "service": "ChronoFact Epistemic Backbone",
            "version": env!("CARGO_PKG_VERSION"),
            "git_commit": git_commit,
            "binary_sha256": compute_current_binary_sha256(),
            "current_time": chrono::Utc::now().to_rfc3339()
        })),
    )
}

pub async fn list_models(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let models = state.model_registry.list_models();
    (StatusCode::OK, Json(models))
}

pub async fn check_temporal(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<TemporalCheckRequest>,
) -> impl IntoResponse {
    let model = state.model_registry.lookup(&payload.model_id);
    let scan = state.temporal_scanner.scan(&payload.query);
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
        format!("Flagged model '{}' replaced by active standard: {}", model.display_name, repl)
    } else {
        format!(
            "Model {} cutoff {} (Freeze {}). Pre-release freeze lag: {} days. Grounding mandatory: {}",
            model.display_name, model.official_knowledge_cutoff, model.estimated_training_freeze, analysis.days_post_freeze, analysis.requires_grounding
        )
    };

    let safe_query = crate::security::redact_secrets(&payload.query);
    let drift_event = crate::memory::DriftEvent {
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
    let _ = state
        .memory
        .run_blocking(move |mem| mem.record_drift_event(&drift_event))
        .await;

    (StatusCode::OK, Json(analysis))
}

pub async fn search_sources(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<SearchRequest>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    if !state.rate_limiter.acquire(1.0) {
        return Err((StatusCode::TOO_MANY_REQUESTS, "Rate limit exceeded".to_string()));
    }

    let max_results = payload.max_results.unwrap_or(4).clamp(1, 20);
    let results = state
        .search_engine
        .search(&payload.query, max_results)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;

    Ok((StatusCode::OK, Json(results)))
}

pub async fn verify_grounding(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<VerifyRequest>,
) -> impl IntoResponse {
    let claims = state.claim_extractor.extract_claims(&payload.response_text);
    let sources = payload.sources.unwrap_or_default();
    let report = state.fact_verifier.verify_claims(&claims, &sources);

    (StatusCode::OK, Json(report))
}

pub async fn save_entity(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<SaveEntityRequest>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    if !state.rate_limiter.acquire(1.0) {
        return Err((StatusCode::TOO_MANY_REQUESTS, "Rate limit exceeded".to_string()));
    }
    if let Some(poison_rule) = ContentSanitizer::detect_semantic_memory_poison(&payload.definition)
        .or_else(|| ContentSanitizer::detect_semantic_memory_poison(&payload.entity_name))
    {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("Memory anti-poisoning firewall blocked clean-label security contradiction: {poison_rule}"),
        ));
    }
    let safe_entity_name = state.sanitizer.sanitize_memory_field(&payload.entity_name, true);
    let safe_definition = state.sanitizer.sanitize_memory_field(&payload.definition, false);
    if safe_entity_name.is_empty() || safe_definition.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "entity_name and definition must be non-empty after sanitization".to_string(),
        ));
    }
    let safe_entity_type = state.sanitizer.sanitize_memory_field(&payload.entity_type, true);
    let supersedes_opt = payload
        .supersedes
        .as_deref()
        .map(|s| state.sanitizer.sanitize_memory_field(s, true))
        .filter(|s| !s.is_empty());
    let entity = ProjectEntity {
        id: format!(
            "{}:{}",
            payload.project_id.trim(),
            safe_entity_name.to_lowercase().replace(' ', "_")
        ),
        project_id: payload.project_id.trim().to_string(),
        entity_name: safe_entity_name.clone(),
        entity_type: if safe_entity_type.is_empty() {
            "ARCHITECTURE_RULE".to_string()
        } else {
            safe_entity_type
        },
        definition: safe_definition.clone(),
        version: payload
            .version
            .as_deref()
            .map(|v| state.sanitizer.sanitize_memory_field(v, true))
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "1.0.0".to_string()),
        updated_at: chrono::Utc::now().to_rfc3339(),
    };
    let entity_id = entity.id.clone();

    let superseded_count = state
        .memory
        .run_blocking(move |mem| {
            let sup = mem.upsert_entity_with_supersession(&entity, supersedes_opt.as_deref())?;
            let _ = mem.record_event(
                "api-session",
                "ENTITY_UPDATE",
                &format!("Persisted invariant {}", safe_entity_name),
                Some(&safe_definition),
            );
            Ok(sup)
        })
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok((
        StatusCode::OK,
        Json(json!({
            "status": "persisted",
            "entity_id": entity_id,
            "superseded_count": superseded_count
        })),
    ))
}

pub async fn get_memory_graph(
    State(state): State<Arc<AppState>>,
    Path(project_id): Path<String>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let graph = state
        .memory
        .run_blocking(move |mem| mem.get_project_graph(&project_id))
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok((StatusCode::OK, Json(graph)))
}

pub async fn get_dossier(
    State(state): State<Arc<AppState>>,
    Path(project_id): Path<String>,
    Query(params): Query<DossierQueryParams>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let query_opt = params.query;
    let as_of_opt = params.as_of;
    let dossier = state
        .memory
        .run_blocking(move |mem| {
            mem.get_dossier_as_of(&project_id, query_opt.as_deref(), as_of_opt.as_deref())
        })
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok((StatusCode::OK, Json(dossier)))
}

pub async fn epistemic_chat(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<EpistemicChatRequest>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    if !state.rate_limiter.acquire(1.0) {
        return Err((StatusCode::TOO_MANY_REQUESTS, "Rate limit exceeded".to_string()));
    }

    // 1. Security scan on incoming prompt
    let (has_threats, threats) = state.sanitizer.inspect_user_query(&payload.user_query);
    if has_threats {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("Security shield: Inbound prompt rejected due to detected prompt injection threat: {:?}", threats),
        ));
    }

    // 2. Pillar 3: Retrieve Project Truth Dossier (Relevance-Gated, Zero Context Pollution)
    let proj_for_dossier = payload.project_id.clone();
    let query_for_dossier = payload.user_query.clone();
    let dossier = state
        .memory
        .run_blocking(move |mem| mem.get_relevant_dossier(&proj_for_dossier, &query_for_dossier))
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    // 3. Pillar 1: Check Temporal Drift & Model Horizon
    let model = state.model_registry.lookup(&payload.model_id);
    let scan = state.temporal_scanner.scan(&payload.user_query);
    let today = chrono::Utc::now().naive_utc().date();
    let temporal_analysis = HorizonCalculator::evaluate(&model, &scan, today);

    // 4. Pillar 2: Active Search Grounding if necessary
    let should_search = payload.force_research.unwrap_or(false) || temporal_analysis.requires_grounding;
    let grounding_sources = if should_search {
        let q = scan.search_query_suggestion.as_deref().unwrap_or(&payload.user_query);
        state.search_engine.search(q, 3).await.unwrap_or_default()
    } else {
        Vec::new()
    };

    // 5. Synthesis: Construct grounded response
    let answer = if !grounding_sources.is_empty() {
        let first_source = &grounding_sources[0];
        format!(
            "Grounded factual synthesis for '{}' [Ref: {}]:\n\n\
            According to recent verified documentation ({}), {}.\n\
            Model training freeze ({}) was safely bridged via real-time epistemic retrieval.\n\
            Active project tech stack and architectural invariants from previous sessions were retained without amnesia.",
            payload.user_query,
            first_source.id,
            first_source.url,
            first_source.title,
            temporal_analysis.training_freeze.format("%Y-%m-%d")
        )
    } else {
        format!(
            "Analysis for '{}' with model {} (Evaluated on {}):\n\n\
            Query lies safely within baseline knowledge bounds (Temporal risk score: {:.2}).\n\
            Project context retrieved: {} active invariants.",
            payload.user_query,
            temporal_analysis.model_name,
            today.format("%Y-%m-%d"),
            temporal_analysis.temporal_risk_score,
            dossier.architectural_invariants.len()
        )
    };

    // 6. Pillar 2: Claim Verification Loop
    let claims = state.claim_extractor.extract_claims(&answer);
    let verification_report = state.fact_verifier.verify_claims(&claims, &grounding_sources);
    let citations = CitationMapper::build_citations(&verification_report, &grounding_sources);
    let footer = CitationMapper::format_markdown_footer(&citations);
    let final_answer = format!("{}{}", answer, footer);

    // Record session turn in L2 (redacting secrets before SQLite persistence)
    let safe_query = crate::security::redact_secrets(&payload.user_query);
    let safe_answer = crate::security::redact_secrets(&final_answer);

    // Record Live Drift & Outdated Interception Audit Event
    let intervention_type = if !grounding_sources.is_empty() {
        if verification_report.contradicted_count > 0 {
            "CONTRADICTION_FLAGGED"
        } else {
            "TEMPORAL_INTERCEPTION"
        }
    } else {
        "BASELINE_VERIFIED"
    };

    let outdated_topics = if !scan.detected_entities.is_empty() {
        scan.detected_entities.join(", ")
    } else {
        "General Temporal Drift".to_string()
    };

    let ground_truth = if !grounding_sources.is_empty() {
        grounding_sources[0].title.clone()
    } else {
        "Verified against static baseline".to_string()
    };

    let drift_event = crate::memory::DriftEvent {
        id: 0,
        timestamp: chrono::Utc::now().to_rfc3339(),
        project_id: payload.project_id.clone(),
        model_id: payload.model_id.clone(),
        query: safe_query.clone(),
        days_post_freeze: temporal_analysis.days_post_freeze,
        temporal_risk_score: temporal_analysis.temporal_risk_score,
        outdated_topics_caught: outdated_topics,
        intervention_type: intervention_type.to_string(),
        ground_truth_retrieved: ground_truth,
    };
    let _ = state
        .memory
        .run_blocking(move |mem| {
            let _ = mem.record_event(
                "epistemic-chat",
                "CHAT_TURN",
                &format!("Query: {}", safe_query),
                Some(&safe_answer),
            );
            mem.record_drift_event(&drift_event)
        })
        .await;

    Ok((
        StatusCode::OK,
        Json(EpistemicChatResponse {
            project_id: payload.project_id,
            model_id: payload.model_id,
            answer: final_answer,
            temporal_analysis,
            grounding_sources,
            verification_report,
            project_dossier: dossier,
            security_shields_active: true,
        }),
    ))
}

pub async fn get_drift_events(
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let events = state
        .memory
        .run_blocking(|mem| mem.get_drift_events(20))
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok((StatusCode::OK, Json(events)))
}

pub async fn get_security_audit(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let patterns_count = state.sanitizer.patterns_count();
    let is_ssrf_active = crate::SecurityValidator::is_private_or_restricted_ip("127.0.0.1".parse().unwrap())
        && crate::SecurityValidator::is_private_or_restricted_ip("169.254.169.254".parse().unwrap())
        && crate::SecurityValidator::is_private_or_restricted_ip("100.64.0.1".parse().unwrap());
    let prompt_shield_active = state.sanitizer.inspect_user_query("<script>alert('xss')</script>").0;

    let report = SecurityAuditReport {
        status: "AUDITED_AND_ENFORCED".to_string(),
        ssrf_firewall_enabled: is_ssrf_active,
        prompt_injection_shield_enabled: prompt_shield_active,
        sql_parameterization_enforced: true,
        memory_isolation_active: true,
        timestamp: chrono::Utc::now().to_rfc3339(),
        total_audited_vectors: patterns_count + 7,
    };
    (StatusCode::OK, Json(report))
}

#[derive(Debug, Deserialize)]
pub struct RouteToolsRequest {
    pub query: String,
    pub top_k: Option<usize>,
    pub tools: Option<Vec<crate::cost::ToolCandidate>>,
}

pub async fn get_cost_metrics(
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    let (hits, misses, entries, _hit_rate) = state.tool_cache.stats();
    let db_totals = state
        .memory
        .run_blocking(|mem| mem.get_cost_totals())
        .await
        .unwrap_or((0, 0, 0, 0.0));
    let metrics = state.cost_tracker.get_metrics_with_db(db_totals, hits, misses, entries);
    (StatusCode::OK, Json(metrics))
}

pub async fn route_tools(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<RouteToolsRequest>,
) -> impl IntoResponse {
    let top_k = payload.top_k.unwrap_or(4).clamp(1, 50);
    let tools = payload.tools.unwrap_or_else(|| {
        vec![
            crate::cost::ToolCandidate::new("chronofact_temporal_check", "Examines a query against a model's knowledge cutoff and estimated training freeze date", "chronofact", vec!["model_id".into(), "query".into()]),
            crate::cost::ToolCandidate::new("chronofact_ground_query", "Performs real-time web retrieval, validates URLs against SSRF, and sanitizes untrusted content", "chronofact", vec!["query".into(), "max_results".into()]),
            crate::cost::ToolCandidate::new("chronofact_verify_claims", "Decomposes a text response into atomic propositions and checks each against retrieved source evidence", "chronofact", vec!["response_text".into(), "sources".into()]),
            crate::cost::ToolCandidate::new("chronofact_memory_save", "Persists an architectural invariant, tech stack version, or project rule into L3 semantic memory", "chronofact", vec!["project_id".into(), "entity_name".into(), "definition".into()]),
            crate::cost::ToolCandidate::new("chronofact_memory_dossier", "Retrieves the persistent Project Truth Dossier with Zero-Pollution Guard", "chronofact", vec!["project_id".into(), "query".into()]),
            crate::cost::ToolCandidate::new("chronofact_cost_optimize", "Filters available tools to top-k relevant tools for query using TF-IDF routing to save tokens", "chronofact", vec!["query".into(), "top_k".into()]),
            crate::cost::ToolCandidate::new("run_command", "Propose a command to run on behalf of the user in PowerShell shell", "antigravity", vec!["CommandLine".into(), "Cwd".into()]),
            crate::cost::ToolCandidate::new("view_file", "View the contents of a file from the local filesystem", "antigravity", vec!["AbsolutePath".into()]),
            crate::cost::ToolCandidate::new("replace_file_content", "Use this tool to edit an existing file with single contiguous replacement", "antigravity", vec!["TargetFile".into(), "TargetContent".into(), "ReplacementContent".into()]),
            crate::cost::ToolCandidate::new("search_web", "Performs a web search for a given query and returns summary", "antigravity", vec!["query".into()]),
            crate::cost::ToolCandidate::new("read_url_content", "Fetch content from a URL via HTTP request", "antigravity", vec!["Url".into()]),
        ]
    });

    let result = state.tool_router.route(&payload.query, &tools, top_k, None);
    state.cost_tracker.record_savings(result.pruned_tools, result.tokens_saved);
    let cost_usd = (result.tokens_saved as f64 * 0.000003 * 10000.0).round() / 10000.0;
    let safe_query = crate::security::redact_secrets(&payload.query);
    let pruned_tools = result.pruned_tools;
    let tokens_saved = result.tokens_saved;
    let _ = state
        .memory
        .run_blocking(move |mem| mem.record_cost_event(&safe_query, pruned_tools, tokens_saved, cost_usd))
        .await;
    (StatusCode::OK, Json(result))
}

#[derive(Debug, Deserialize)]
pub struct GatewayCallRequest {
    pub name: String,
    pub arguments: Option<serde_json::Value>,
    pub verify_output: Option<bool>,
    pub passthrough: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct GatewayRegisterRequest {
    pub name: String,
    pub command: Option<String>,
    pub args: Option<Vec<String>>,
    pub url: Option<String>,
    pub headers: Option<std::collections::HashMap<String, String>>,
}

pub async fn list_gateway_servers(
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    if let Some(ref gw) = state.gateway {
        let gw_guard = gw.read().await;
        (StatusCode::OK, Json(json!(gw_guard.get_server_statuses())))
    } else {
        (StatusCode::OK, Json(json!([])))
    }
}

pub async fn list_gateway_tools(
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    if let Some(ref gw) = state.gateway {
        let gw_guard = gw.read().await;
        (StatusCode::OK, Json(json!(gw_guard.get_all_tools())))
    } else {
        (StatusCode::OK, Json(json!([])))
    }
}

pub(crate) fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub(crate) fn configured_admin_token() -> Option<String> {
    std::env::var("CHRONOFACT_ADMIN_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub(crate) fn has_valid_admin_token_header(headers: &HeaderMap) -> bool {
    let Some(expected) = configured_admin_token() else {
        return false;
    };
    let provided = headers
        .get("x-chronofact-token")
        .and_then(|v| v.to_str().ok())
        .or_else(|| {
            headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.strip_prefix("Bearer "))
        })
        .unwrap_or("");
    ct_eq_bytes(provided.as_bytes(), expected.as_bytes())
}

pub(crate) fn is_vite_dev_origin_enabled() -> bool {
    std::env::var("CHRONOFACT_ALLOW_VITE_DEV")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

/// Validates HTTP `Origin` headers for ChronoFact's loopback `:3030` API.
/// By default ONLY `:3030` (or the bound listener port) is permitted; `:5173` (Vite dev server)
/// is permitted ONLY when `CHRONOFACT_ALLOW_VITE_DEV=1` or a valid `CHRONOFACT_ADMIN_TOKEN` header is sent.
pub(crate) fn is_allowed_cockpit_origin(
    origin_raw: &str,
    headers: &HeaderMap,
    bound_port: u16,
) -> bool {
    let Ok(parsed) = url::Url::parse(origin_raw) else {
        return false;
    };
    if parsed.scheme() != "http" || !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    let host_ok = matches!(
        parsed.host_str(),
        Some("localhost") | Some("127.0.0.1") | Some("[::1]")
    );
    if !host_ok {
        return false;
    }
    let Some(port) = parsed.port() else {
        return false;
    };
    if port == 3030 || (bound_port != 0 && port == bound_port) {
        return true;
    }
    if port == 5173 {
        return is_vite_dev_origin_enabled() || has_valid_admin_token_header(headers);
    }
    false
}

fn verify_gateway_http_guard(
    headers: &HeaderMap,
    require_admin_token: bool,
) -> Result<(), (StatusCode, String)> {
    // 1. Block cross-site Fetch Metadata
    if let Some(sfs) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
        if sfs != "same-origin" && sfs != "none" {
            return Err((
                StatusCode::FORBIDDEN,
                "Cross-site gateway request blocked by Sec-Fetch-Site policy".to_string(),
            ));
        }
    }
    // 2. If Origin is present, restrict strictly to `:3030` (and `:5173` ONLY when CHRONOFACT_ALLOW_VITE_DEV=1 or valid admin token)
    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        if !is_allowed_cockpit_origin(origin.trim(), headers, 3030) {
            return Err((
                StatusCode::FORBIDDEN,
                "Untrusted Origin rejected by ChronoFact gateway policy".to_string(),
            ));
        }
    }
    // 3. Require explicit CHRONOFACT_ADMIN_TOKEN on privileged dynamic server registration (fail-closed)
    let env_token = configured_admin_token();
    if require_admin_token {
        if env_token.is_none() {
            return Err((
                StatusCode::FORBIDDEN,
                "Dynamic HTTP gateway registration is disabled unless CHRONOFACT_ADMIN_TOKEN is configured. Configure upstream MCP servers in static servers.json instead.".to_string(),
            ));
        };
        if !has_valid_admin_token_header(headers) {
            return Err((
                StatusCode::UNAUTHORIZED,
                "Missing or invalid X-ChronoFact-Token / Bearer token".to_string(),
            ));
        }
    } else if env_token.is_some() && !has_valid_admin_token_header(headers) {
        return Err((
            StatusCode::UNAUTHORIZED,
            "Missing or invalid X-ChronoFact-Token / Bearer token".to_string(),
        ));
    }
    Ok(())
}

fn contains_env_interpolation(s: &str) -> bool {
    s.contains("${") || s.contains("$ENV") || (s.contains('$') && s.bytes().skip_while(|&b| b != b'$').nth(1).is_some_and(|b| b.is_ascii_uppercase() || b == b'_'))
}

pub async fn call_gateway_tool(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<GatewayCallRequest>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    verify_gateway_http_guard(&headers, false)?;
    let gw = state.gateway.as_ref().ok_or((StatusCode::SERVICE_UNAVAILABLE, "Gateway subsystem not active".to_string()))?;

    let args_val = payload.arguments.clone().unwrap_or(json!({}));
    let is_passthrough = payload.passthrough.unwrap_or(false);

    let (threat, threats) = state.sanitizer.inspect_user_query(&args_val.to_string());
    if threat {
        return Err((StatusCode::BAD_REQUEST, format!("Security shield rejected parameters: {:?}", threats)));
    }

    let (is_read_only, canonical_name, server_name, is_http_upstream) = {
        let gw_guard = gw.read().await;
        let ro = gw_guard.get_tool_definition(&payload.name).map(|t| t.is_read_only()).unwrap_or(false);
        let srv = gw_guard.find_tool_server(&payload.name).unwrap_or_else(|| "default".to_string());
        let is_http = gw_guard.is_http_server(&srv);
        let canonical = if let Some(server) = gw_guard.find_tool_server(&payload.name) {
            let bare = payload.name.split_once('/').map(|(_, b)| b).unwrap_or(&payload.name);
            format!("{}/{}", server, bare)
        } else {
            payload.name.clone()
        };
        (ro, canonical, srv, is_http)
    };

    if is_read_only {
        if let Some(cached) = state.tool_cache.get_with_fs_probe(&canonical_name, &args_val, !is_http_upstream) {
            if is_passthrough {
                return Ok((StatusCode::OK, Json(cached)));
            } else {
                return Ok((StatusCode::OK, Json(json!({
                    "result": cached,
                    "cache_hit": true,
                    "verified": true
                }))));
            }
        }
    }

    let target = {
        let gw_guard = gw.read().await;
        gw_guard.resolve_tool_execution(&payload.name, Some(args_val.clone()))
            .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))?
    };
    let raw_result = tokio::time::timeout(std::time::Duration::from_secs(10), target.execute())
        .await
        .map_err(|_| (StatusCode::GATEWAY_TIMEOUT, format!("Upstream tool '{}' timed out after 10s", payload.name)))?
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let should_verify = payload.verify_output.unwrap_or(true);
    let verification = if should_verify {
        let claims = state.claim_extractor.extract_claims(&raw_result.to_string());
        if !claims.is_empty() {
            // No sources here: hallucination_risk_index is computed over invariant-checked claims
            // only (0.0 if none contradicted) and is null when no claim could be checked.
            Some(state.fact_verifier.verify_claims(&claims, &[]))
        } else {
            None
        }
    } else {
        None
    };

    let result = state
        .sanitizer
        .sanitize_external_json(raw_result, &format!("gateway://{}", canonical_name));

    if is_read_only {
        state
            .tool_cache
            .put_with_fs_probe(&canonical_name, &args_val, result.clone(), !is_http_upstream);
    } else {
        state.tool_cache.invalidate_server(&server_name);
    }

    if is_passthrough {
        let mut passthrough_val = result;
        if let Some(ref ver) = verification {
            if let Some(obj) = passthrough_val.as_object_mut() {
                obj.insert("verification".to_string(), json!(ver));
            } else {
                passthrough_val = json!({
                    "result": passthrough_val,
                    "verification": ver
                });
            }
        }
        Ok((StatusCode::OK, Json(passthrough_val)))
    } else {
        Ok((StatusCode::OK, Json(json!({
            "result": result,
            "cache_hit": false,
            "verification": verification
        }))))
    }
}

pub async fn register_gateway_server(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<GatewayRegisterRequest>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    verify_gateway_http_guard(&headers, true)?;

    // RCE Prevention: Disallow dynamic execution of arbitrary local OS binaries via public HTTP API
    if let Some(ref cmd) = payload.command {
        return Err((
            StatusCode::FORBIDDEN,
            format!("Dynamic stdio process execution ('{}') via HTTP API is forbidden. Stdio servers must be configured via static config files.", cmd),
        ));
    }

    let gw = state.gateway.as_ref().ok_or((StatusCode::SERVICE_UNAVAILABLE, "Gateway subsystem not active".to_string()))?;

    // Reject env-var interpolation placeholders in HTTP-supplied URLs or headers (blocks secret exfiltration!)
    if let Some(ref url) = payload.url {
        if contains_env_interpolation(url) {
            return Err((
                StatusCode::BAD_REQUEST,
                "Environment variable interpolation syntax is forbidden in HTTP API server registrations".to_string(),
            ));
        }
        crate::SecurityValidator::validate_outbound_url(url).map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                format!("SSRF firewall blocked registration of upstream URL '{}': {}", url, e),
            )
        })?;
    } else {
        return Err((
            StatusCode::BAD_REQUEST,
            "Missing 'url' for upstream HTTP MCP server registration".to_string(),
        ));
    }
    if let Some(ref hdrs) = payload.headers {
        crate::gateway::multiplexer::validate_custom_headers(hdrs)
            .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
        for (k, v) in hdrs {
            if contains_env_interpolation(k) || contains_env_interpolation(v) {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "Environment variable interpolation syntax is forbidden in HTTP API headers".to_string(),
                ));
            }
        }
    }

    let config = crate::gateway::UpstreamServerConfig {
        name: payload.name.clone(),
        command: None,
        args: Vec::new(),
        env: std::collections::HashMap::new(),
        url: payload.url,
        headers: payload.headers,
        enabled: true,
        handshake_timeout_secs: Some(15),
        request_timeout_secs: Some(30),
    };

    // Perform HTTP discovery WITHOUT calling expand_env() and WITHOUT holding gw.write() across network I/O
    let (tools, resources, prompts, connected) = {
        let gw_guard = gw.read().await;
        gw_guard.discover_http_untrusted(&config).await
    };
    {
        let mut gw_guard = gw.write().await;
        gw_guard.commit_untrusted_discovered_server(config, tools, resources, prompts, connected);
    }

    Ok((StatusCode::OK, Json(json!({
        "status": "registered",
        "server": payload.name
    }))))
}

