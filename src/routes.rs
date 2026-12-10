use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use moka::future::Cache;
use serde::Serialize;
use tower_http::trace::TraceLayer;
use tracing::{info, warn};

use crate::config::{AppConfig, LogFrameContent};
use crate::frames::{InferenceHookFrame, VerdictAction, VerdictResponse};
use crate::policy::{PolicyEngine, PolicyError};
use crate::webhook::WebhookVerifier;

/// Maximum request frame size accepted from Cursor (64 MiB per Inference Hooks docs).
const MAX_FRAME_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<AppConfig>,
    pub verifier: WebhookVerifier,
    pub engine: PolicyEngine,
    pub dedup_cache: Cache<String, VerdictResponse>,
}

impl AppState {
    pub fn new(config: Arc<AppConfig>, verifier: WebhookVerifier, engine: PolicyEngine) -> Self {
        let dedup_cache = Cache::builder()
            .max_capacity(10_000)
            .time_to_live(Duration::from_secs(config.dedup_ttl_secs.max(1)))
            .build();
        Self {
            config,
            verifier,
            engine,
            dedup_cache,
        }
    }
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/v1/hooks/grokbot", post(handle_inference_hook))
        .route("/webhook", post(handle_inference_hook))
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .layer(DefaultBodyLimit::max(MAX_FRAME_BYTES))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

#[derive(Serialize)]
struct HealthResponse<'a> {
    status: &'a str,
}

#[derive(Serialize)]
struct ReadyResponse<'a> {
    status: &'a str,
    decision_provider: &'a str,
    failure_mode: &'a str,
}

async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, axum::Json(HealthResponse { status: "ok" }))
}

async fn readyz(State(state): State<AppState>) -> impl IntoResponse {
    let failure_mode = match state.config.failure_mode {
        crate::config::FailureMode::Http503 => "http_503",
        crate::config::FailureMode::FailOpenAllow => "fail_open_allow",
    };
    (
        StatusCode::OK,
        axum::Json(ReadyResponse {
            status: "ready",
            decision_provider: state.config.decision_provider.as_str(),
            failure_mode,
        }),
    )
}

async fn handle_inference_hook(
    State(state): State<AppState>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> Response {
    let req_started = Instant::now();
    let frame_bytes = raw_body.len();
    // 1. Verify custom auth headers + Standard Webhooks signature over exact raw body bytes
    let verified = match state.verifier.verify(&headers, &raw_body) {
        Ok(v) => v,
        Err(err) => {
            warn!(error = %err, "rejected inference hook due to authentication/signature failure");
            return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
        }
    };

    // 2. Retry deduplication by webhook-id (Cursor retries once on connection failure with same ID)
    if let Some(cached_verdict) = state.dedup_cache.get(&verified.webhook_id).await {
        info!(
            webhook_id = %verified.webhook_id,
            action = ?cached_verdict.action,
            reference_id = cached_verdict.reference_id.as_deref().unwrap_or("-"),
            dedup_hit = true,
            "returning cached inference hook verdict"
        );
        return (StatusCode::OK, axum::Json(cached_verdict)).into_response();
    }

    // 3. Parse Grok Bot frame
    let frame: InferenceHookFrame = match serde_json::from_slice(&raw_body) {
        Ok(f) => f,
        Err(err) => {
            warn!(
                webhook_id = %verified.webhook_id,
                error = %err,
                "failed to parse inference hook JSON frame"
            );
            return (StatusCode::BAD_REQUEST, "invalid frame payload").into_response();
        }
    };

    if frame.request_id != verified.webhook_id {
        warn!(
            webhook_id = %verified.webhook_id,
            request_id = %frame.request_id,
            "webhook-id header does not match frame.request_id"
        );
        return (StatusCode::BAD_REQUEST, "webhook-id mismatch").into_response();
    }

    // 4. Evaluate frame policy via Stage 1 (Decision API) + optional Stage 2 (LLM escalation)
    match state.engine.evaluate(&frame).await {
        Ok(outcome) => {
            if !frame.is_config_test() {
                state
                    .dedup_cache
                    .insert(verified.webhook_id.clone(), outcome.verdict.clone())
                    .await;
            }

            let max_chars = state.config.log_frame_max_chars;
            let frame_content_log = match state.config.log_frame_content {
                LogFrameContent::Off => None,
                LogFrameContent::DeniedOnly => {
                    if outcome.verdict.action == VerdictAction::Deny
                        || outcome.log_only_hits.is_some()
                    {
                        outcome
                            .inspected_text
                            .as_deref()
                            .map(|s| truncate_for_log(s, max_chars))
                    } else {
                        None
                    }
                }
                LogFrameContent::Inspected => outcome
                    .inspected_text
                    .as_deref()
                    .map(|s| truncate_for_log(s, max_chars)),
                LogFrameContent::Raw => Some(truncate_for_log(
                    &String::from_utf8_lossy(&raw_body),
                    max_chars,
                )),
            };

            let action_str = match outcome.verdict.action {
                VerdictAction::Allow => "allow",
                VerdictAction::Deny => "deny",
            };

            if let Some(frame_content) = frame_content_log {
                info!(
                    request_id = %frame.request_id,
                    tenant_id = frame.tenant_id.as_deref().unwrap_or("-"),
                    actor_id = frame.actor_id().unwrap_or("-"),
                    session_id = frame.session_id.as_deref().unwrap_or("-"),
                    source_app = %frame.source.application,
                    frame_type = frame.frame_type.as_str(),
                    model = frame.model.as_deref().unwrap_or("-"),
                    stage = outcome.stage,
                    provider = outcome.provider_used.map(|p| p.as_str()).unwrap_or("-"),
                    action = action_str,
                    reference_id = outcome.verdict.reference_id.as_deref().unwrap_or("-"),
                    deny_reason = outcome.verdict.deny_reason.as_deref().unwrap_or("-"),
                    max_prob = outcome.max_prob,
                    rule_scores = outcome.rule_scores.as_deref().unwrap_or("-"),
                    log_only_hits = outcome.log_only_hits.as_deref().unwrap_or("-"),
                    latency_ms = outcome.latency_ms,
                    dedup_hit = false,
                    frame_content = %frame_content,
                    "inference hook evaluated"
                );
            } else {
                // Default (LOG_FRAME_CONTENT=off): log ONLY opaque identifiers and metadata
                info!(
                    request_id = %frame.request_id,
                    tenant_id = frame.tenant_id.as_deref().unwrap_or("-"),
                    actor_id = frame.actor_id().unwrap_or("-"),
                    session_id = frame.session_id.as_deref().unwrap_or("-"),
                    source_app = %frame.source.application,
                    frame_type = frame.frame_type.as_str(),
                    model = frame.model.as_deref().unwrap_or("-"),
                    stage = outcome.stage,
                    provider = outcome.provider_used.map(|p| p.as_str()).unwrap_or("-"),
                    action = action_str,
                    reference_id = outcome.verdict.reference_id.as_deref().unwrap_or("-"),
                    max_prob = outcome.max_prob,
                    rule_scores = outcome.rule_scores.as_deref().unwrap_or("-"),
                    log_only_hits = outcome.log_only_hits.as_deref().unwrap_or("-"),
                    latency_ms = outcome.latency_ms,
                    dedup_hit = false,
                    "inference hook evaluated"
                );
            }

            (StatusCode::OK, axum::Json(outcome.verdict)).into_response()
        }
        Err(PolicyError::UpstreamUnavailable(err)) => {
            warn!(
                request_id = %frame.request_id,
                tenant_id = frame.tenant_id.as_deref().unwrap_or("-"),
                actor_id = frame.actor_id().unwrap_or("-"),
                source_app = %frame.source.application,
                frame_type = frame.frame_type.as_str(),
                frame_bytes,
                latency_ms = req_started.elapsed().as_millis() as u64,
                error = %err,
                "returning 503 because upstream LiteLLM evaluation failed"
            );
            // Do NOT cache 503 failures so Cursor retries / recovery checks re-evaluate cleanly.
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "policy evaluation unavailable",
            )
                .into_response()
        }
    }
}

pub fn truncate_for_log(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return s.to_string();
    }
    let total = s.chars().count();
    if total <= max_chars {
        s.to_string()
    } else {
        let head: String = s.chars().take(max_chars).collect();
        format!("{head}...[truncated, total {total} chars]")
    }
}

#[cfg(test)]
mod tests {
    use super::truncate_for_log;

    #[test]
    fn truncates_log_content_safely() {
        assert_eq!(truncate_for_log("hello", 0), "hello");
        assert_eq!(truncate_for_log("hello", 10), "hello");
        assert_eq!(
            truncate_for_log("hello world", 5),
            "hello...[truncated, total 11 chars]"
        );
    }
}
