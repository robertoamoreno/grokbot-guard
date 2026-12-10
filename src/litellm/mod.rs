pub mod chat;
pub mod decisions;

use std::time::Duration;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum LiteLlmError {
    #[error("request deadline exhausted before calling LiteLLM")]
    DeadlineExhausted,
    #[error("LiteLLM request timed out: {0}")]
    Timeout(reqwest::Error),
    #[error("HTTP transport error calling LiteLLM: {0}")]
    Transport(reqwest::Error),
    #[error("LiteLLM returned HTTP {status}: {body}")]
    HttpStatus { status: u16, body: String },
    #[error("failed to parse LiteLLM response JSON: {0}")]
    InvalidResponse(String),
}

impl LiteLlmError {
    pub fn from_reqwest(err: reqwest::Error) -> Self {
        if err.is_timeout() {
            Self::Timeout(err)
        } else {
            Self::Transport(err)
        }
    }
}

#[derive(Debug, Clone)]
pub struct LiteLlmClient {
    pub(crate) http: reqwest::Client,
    pub(crate) base_url: String,
    pub(crate) api_key: String,
}

impl LiteLlmClient {
    pub fn new(
        base_url: String,
        api_key: String,
        connect_timeout_ms: u64,
    ) -> Result<Self, reqwest::Error> {
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_millis(connect_timeout_ms.max(100)))
            // Close idle pooled sockets before typical 60s edge/ALB idle timeouts
            .pool_idle_timeout(Duration::from_secs(45))
            .tcp_keepalive(Duration::from_secs(30))
            .build()?;
        Ok(Self {
            http,
            base_url: base_url.trim_end_matches('/').to_string(),
            api_key,
        })
    }

    pub(crate) fn apply_auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if self.api_key.is_empty() {
            req
        } else {
            req.bearer_auth(&self.api_key)
        }
    }
}
