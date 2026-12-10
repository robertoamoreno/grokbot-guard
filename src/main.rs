use std::fs::OpenOptions;
use std::path::Path;
use std::sync::{Arc, Mutex};

use tokio::net::TcpListener;
use tracing::{error, info};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer, Registry};

use grokbot_guard::config::{AppConfig, LogFormat};
use grokbot_guard::litellm::LiteLlmClient;
use grokbot_guard::policy::PolicyEngine;
use grokbot_guard::routes::{AppState, build_router};
use grokbot_guard::webhook::WebhookVerifier;

#[tokio::main]
async fn main() {
    let _ = dotenvy::dotenv();

    let config = match AppConfig::from_env_and_file() {
        Ok(cfg) => Arc::new(cfg),
        Err(err) => {
            eprintln!("failed to load configuration: {err}");
            std::process::exit(1);
        }
    };

    if let Err(err) = init_logging(&config) {
        eprintln!("failed to initialize logging: {err}");
        std::process::exit(1);
    }

    let verifier = match WebhookVerifier::new(
        &config.webhook_signing_secrets,
        config.max_timestamp_skew_secs,
        config.custom_auth_headers.clone(),
    ) {
        Ok(v) => v,
        Err(err) => {
            error!(error = %err, "failed to initialize webhook verifier");
            std::process::exit(1);
        }
    };

    let litellm = match LiteLlmClient::new(
        config.litellm_base_url.clone(),
        config.litellm_api_key.clone(),
        config.connect_timeout_ms,
    ) {
        Ok(c) => c,
        Err(err) => {
            error!(error = %err, "failed to initialize LiteLLM HTTP client");
            std::process::exit(1);
        }
    };

    let engine = PolicyEngine::new(Arc::clone(&config), litellm);
    let state = AppState::new(Arc::clone(&config), verifier, engine);
    let app = build_router(state);

    let listener = match TcpListener::bind(&config.bind_addr).await {
        Ok(l) => l,
        Err(err) => {
            error!(bind_addr = %config.bind_addr, error = %err, "failed to bind TCP listener");
            std::process::exit(1);
        }
    };

    let static_rules = if config.enable_static_patterns {
        config.compiled_policy.enabled_static_patterns.len()
    } else {
        0
    };
    let decision_rules = config
        .policy
        .decision_rules
        .iter()
        .filter(|r| r.enabled)
        .count();

    info!(
        bind_addr = %config.bind_addr,
        decision_provider = config.decision_provider.as_str(),
        decision_model = config.decision_models.model_for(config.decision_provider),
        llm_escalation_enabled = config.llm_escalation_enabled,
        enable_static_patterns = config.enable_static_patterns,
        static_rules,
        decision_rules,
        policy_reload_interval_secs = config.policy_reload_interval_secs,
        log_level = %config.log_level,
        log_frame_content = config.log_frame_content.as_str(),
        log_file = config.log_file.as_deref().unwrap_or("-"),
        skip_tool_results = config.policy.skip_tool_results,
        "grokbot-guard server listening"
    );

    if let Err(err) = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
    {
        error!(error = %err, "server exited with error");
        std::process::exit(1);
    }
}

fn init_logging(config: &AppConfig) -> Result<(), String> {
    type FilteredReg = tracing_subscriber::layer::Layered<EnvFilter, Registry>;

    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        // Keep noisy low-level HTTP/TLS crates at warn unless explicitly overridden via RUST_LOG
        let level = &config.log_level;
        EnvFilter::new(format!(
            "{level},hyper=warn,h2=warn,rustls=warn,reqwest=info"
        ))
    });

    let mut layers: Vec<Box<dyn Layer<FilteredReg> + Send + Sync>> = Vec::new();

    let stdout_layer: Box<dyn Layer<FilteredReg> + Send + Sync> = match config.log_format {
        LogFormat::Json => tracing_subscriber::fmt::layer().json().boxed(),
        LogFormat::Pretty => tracing_subscriber::fmt::layer().pretty().boxed(),
        LogFormat::Text => tracing_subscriber::fmt::layer().compact().boxed(),
    };
    layers.push(stdout_layer);

    if let Some(ref path_str) = config.log_file {
        let path = Path::new(path_str);
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create log directory {}: {e}", parent.display()))?;
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| format!("failed to open LOG_FILE '{}': {e}", path.display()))?;
        let writer = Mutex::new(file);
        let file_layer: Box<dyn Layer<FilteredReg> + Send + Sync> = match config.log_format {
            LogFormat::Json => tracing_subscriber::fmt::layer()
                .json()
                .with_ansi(false)
                .with_writer(writer)
                .boxed(),
            LogFormat::Pretty => tracing_subscriber::fmt::layer()
                .pretty()
                .with_ansi(false)
                .with_writer(writer)
                .boxed(),
            LogFormat::Text => tracing_subscriber::fmt::layer()
                .compact()
                .with_ansi(false)
                .with_writer(writer)
                .boxed(),
        };
        layers.push(file_layer);
    }

    Registry::default()
        .with(env_filter)
        .with(layers)
        .try_init()
        .map_err(|e| e.to_string())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    info!("shutdown signal received, draining connections");
}
