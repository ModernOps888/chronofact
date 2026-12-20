use super::handlers::*;
use axum::{
    extract::Request,
    http::{header, StatusCode},
    middleware::{self, Next},
    response::Response,
    routing::{get, post},
    Router,
};
use std::net::SocketAddr;
use std::sync::Arc;
use tower_http::cors::{Any, CorsLayer};

/// DNS-Rebinding & Host Header Guard for loopback HTTP server (`127.0.0.1:3030`).
fn is_valid_loopback_host_header(host: &str) -> bool {
    let trimmed = host.trim();
    if let Some(rest) = trimmed.strip_prefix("[::1]") {
        if rest.is_empty() {
            return true;
        }
        return rest
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .is_some();
    }
    if let Some((name, port_str)) = trimmed.rsplit_once(':') {
        matches!(name, "localhost" | "127.0.0.1") && port_str.parse::<u16>().is_ok()
    } else {
        matches!(trimmed, "localhost" | "127.0.0.1")
    }
}

async fn loopback_host_guard(req: Request, next: Next) -> Result<Response, StatusCode> {
    let Some(host_val) = req.headers().get(header::HOST) else {
        return Err(StatusCode::FORBIDDEN);
    };
    let h = host_val.to_str().unwrap_or("");
    if !is_valid_loopback_host_header(h) {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(next.run(req).await)
}

/// Perimeter CSRF, Fetch-Metadata, Origin, and Admin-Token guard enforced across all `/api/*`
/// routes except `/api/health`.
async fn api_perimeter_guard(bound_port: u16, req: Request, next: Next) -> Result<Response, StatusCode> {
    let path = req.uri().path();
    if path == "/api/health" || req.method() == axum::http::Method::OPTIONS {
        return Ok(next.run(req).await);
    }

    let headers = req.headers();

    // 1. Enforce Sec-Fetch-Site (`same-origin` or `none` only)
    if let Some(sfs) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
        let trimmed = sfs.trim();
        if trimmed != "same-origin" && trimmed != "none" {
            return Err(StatusCode::FORBIDDEN);
        }
    }

    // 2. Enforce Origin (`:3030` / bound port only by default; `:5173` permitted ONLY when
    //    `CHRONOFACT_ALLOW_VITE_DEV=1` or valid `CHRONOFACT_ADMIN_TOKEN` header is sent)
    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        if !is_allowed_cockpit_origin(origin.trim(), headers, bound_port) {
            return Err(StatusCode::FORBIDDEN);
        }
    }

    // 3. Enforce CHRONOFACT_ADMIN_TOKEN across all `/api/*` routes (except `/api/health`) whenever configured
    if configured_admin_token().is_some() && !has_valid_admin_token_header(headers) {
        return Err(StatusCode::UNAUTHORIZED);
    }

    Ok(next.run(req).await)
}

async fn security_headers_middleware(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        header::HeaderName::from_static("x-content-type-options"),
        header::HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::HeaderName::from_static("x-frame-options"),
        header::HeaderValue::from_static("DENY"),
    );
    headers.insert(
        header::HeaderName::from_static("referrer-policy"),
        header::HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        header::HeaderValue::from_static("default-src 'self'; frame-ancestors 'none'; object-src 'none'"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    resp
}

pub struct ApiServer {
    state: Arc<AppState>,
    port: u16,
}

impl ApiServer {
    pub fn new(state: Arc<AppState>, port: u16) -> Self {
        Self { state, port }
    }

    pub fn router(&self) -> Router {
        let bound_port = self.port;
        let cors = CorsLayer::new()
            .allow_origin(tower_http::cors::AllowOrigin::predicate(
                move |origin, parts| {
                    let Ok(s) = origin.to_str() else {
                        return false;
                    };
                    is_allowed_cockpit_origin(s.trim(), &parts.headers, bound_port)
                },
            ))
            .allow_methods(Any)
            .allow_headers(Any);

        Router::new()
            .route("/api/health", get(health_check))
            .route("/api/models", get(list_models))
            .route("/api/temporal/check", post(check_temporal))
            .route("/api/research/search", post(search_sources))
            .route("/api/grounding/verify", post(verify_grounding))
            .route("/api/memory/entity", post(save_entity))
            .route("/api/memory/graph/:project_id", get(get_memory_graph))
            .route("/api/memory/dossier/:project_id", get(get_dossier))
            .route("/api/chat/epistemic", post(epistemic_chat))
            .route("/api/drift/events", get(get_drift_events))
            .route("/api/security/audit", get(get_security_audit))
            .route("/api/cost/metrics", get(get_cost_metrics))
            .route("/api/cost/route", post(route_tools))
            .route("/api/gateway/servers", get(list_gateway_servers).post(register_gateway_server))
            .route("/api/gateway/tools", get(list_gateway_tools))
            .route("/api/gateway/call", post(call_gateway_tool))
            .layer(middleware::from_fn(move |req, next| {
                api_perimeter_guard(bound_port, req, next)
            }))
            .layer(cors)
            .layer(middleware::from_fn(security_headers_middleware))
            .layer(middleware::from_fn(loopback_host_guard))
            .with_state(self.state.clone())
    }

    pub async fn run(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let app = self.router();
        let addr = SocketAddr::from(([127, 0, 0, 1], self.port));
        let listener = tokio::net::TcpListener::bind(addr).await?;
        tracing::info!("🚀 ChronoFact Epistemic API Server listening on http://{}", addr);
        axum::serve(listener, app)
            .with_graceful_shutdown(shutdown_signal())
            .await?;
        tracing::info!("🛑 ChronoFact Epistemic API Server gracefully stopped.");
        Ok(())
    }

    /// Co-hosts the ChronoFact HTTP API on `127.0.0.1:3030` in a background task when launched in `mcp` mode.
    /// If port `3030` is already bound by an existing daemon, silently skips binding.
    pub async fn try_run_background(self) {
        let app = self.router();
        let addr = SocketAddr::from(([127, 0, 0, 1], self.port));
        if let Ok(listener) = tokio::net::TcpListener::bind(addr).await {
            tracing::info!("🚀 ChronoFact Co-Hosted HTTP API active on http://{}", addr);
            let _ = axum::serve(listener, app).await;
        } else {
            tracing::info!("ChronoFact HTTP API port {} already bound by an active daemon.", self.port);
        }
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install signal handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
