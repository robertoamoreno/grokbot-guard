use std::fmt::Write;
use std::time::{Duration, Instant};

use crate::config::{
    AppConfig, DecisionRule, FailureMode, LlmFailureFallback, LogFormat, QuestionType, RuleMode,
    RuleTarget,
};
use crate::litellm::LiteLlmClient;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    Pass,
    Warn,
    Skip,
}

#[derive(Debug, Clone)]
pub struct PreflightCheck {
    pub name: &'static str,
    pub status: CheckStatus,
    pub detail: String,
    pub latency_ms: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct PreflightReport {
    pub checks: Vec<PreflightCheck>,
}

impl PreflightReport {
    pub fn warning_count(&self) -> usize {
        self.checks
            .iter()
            .filter(|c| c.status == CheckStatus::Warn)
            .count()
    }
}

pub async fn run_preflight_checks(
    config: &AppConfig,
    litellm: &LiteLlmClient,
    bound_addr: &str,
) -> PreflightReport {
    let mut checks = Vec::with_capacity(7);

    // 1. Local components
    let rotation_count = config.webhook_signing_secrets.len().saturating_sub(1);
    let custom_hdrs = config.custom_auth_headers.len();
    checks.push(PreflightCheck {
        name: "Webhook Verifier",
        status: CheckStatus::Pass,
        detail: format!(
            "1 primary + {rotation_count} rotation secret(s) · skew ±{}s · {custom_hdrs} custom header(s)",
            config.max_timestamp_skew_secs
        ),
        latency_ms: None,
    });

    let (static_enf, static_log, dec_enf, dec_log) = rule_counts(config);
    let static_summary = if config.enable_static_patterns {
        format!("{static_enf} enforced / {static_log} log_only")
    } else {
        "disabled".to_string()
    };
    checks.push(PreflightCheck {
        name: "Policy Engine",
        status: CheckStatus::Pass,
        detail: format!(
            "static({static_summary}) · decisions({dec_enf} enforced / {dec_log} log_only)"
        ),
        latency_ms: None,
    });

    let log_detail = match &config.log_file {
        Some(path) => format!("tee -> {path} ({})", config.log_format.as_str()),
        None => "stdout only".to_string(),
    };
    checks.push(PreflightCheck {
        name: "Log Sink",
        status: CheckStatus::Pass,
        detail: log_detail,
        latency_ms: None,
    });

    checks.push(PreflightCheck {
        name: "TCP Listener",
        status: CheckStatus::Pass,
        detail: format!("bound {bound_addr}"),
        latency_ms: None,
    });

    // 2. Upstream LiteLLM checks (concurrent & non-fatal)
    if !config.startup_preflight {
        checks.push(PreflightCheck {
            name: "LiteLLM Services",
            status: CheckStatus::Skip,
            detail: "disabled via STARTUP_PREFLIGHT=false".to_string(),
            latency_ms: None,
        });
        return PreflightReport { checks };
    }

    let timeout = Duration::from_millis(config.startup_preflight_timeout_ms.max(200));
    let synthetic_rule = DecisionRule {
        id: "startup_preflight".to_string(),
        enabled: true,
        mode: RuleMode::Enforce,
        applies_to: vec![RuleTarget::Prompt],
        question_type: QuestionType::Predicate,
        instructions: "Does this health check text expose a live secret key?".to_string(),
        choices: Vec::new(),
        levels: Vec::new(),
        low_threshold: 0.30,
        high_threshold: 0.85,
        deny_reason: "Preflight check".to_string(),
        exclude_actors: Vec::new(),
    };

    let (gw_check, stage1_check, stage2_check) = tokio::join!(
        probe_litellm_gateway(litellm, timeout),
        probe_stage1_decisions(config, litellm, &synthetic_rule, timeout),
        probe_stage2_judge(config, litellm, &synthetic_rule, timeout),
    );

    checks.push(gw_check);
    checks.push(stage1_check);
    checks.push(stage2_check);

    PreflightReport { checks }
}

async fn probe_litellm_gateway(litellm: &LiteLlmClient, timeout: Duration) -> PreflightCheck {
    let started = Instant::now();
    let base_display = sanitize_url_for_display(&litellm.base_url);
    let liveliness_url = format!("{}/health/liveliness", litellm.base_url);

    let liveliness_req = litellm.apply_auth(litellm.http.get(&liveliness_url).timeout(timeout));
    match liveliness_req.send().await {
        Ok(resp) if resp.status().is_success() => PreflightCheck {
            name: "LiteLLM Gateway",
            status: CheckStatus::Pass,
            detail: format!("{base_display} (/health/liveliness)"),
            latency_ms: Some(started.elapsed().as_millis() as u64),
        },
        Ok(resp) => {
            let live_status = resp.status();
            let models_url = format!("{}/v1/models", litellm.base_url);
            let models_req = litellm.apply_auth(litellm.http.get(&models_url).timeout(timeout));
            match models_req.send().await {
                Ok(m_resp) if m_resp.status().is_success() => PreflightCheck {
                    name: "LiteLLM Gateway",
                    status: CheckStatus::Pass,
                    detail: format!("{base_display} (/v1/models)"),
                    latency_ms: Some(started.elapsed().as_millis() as u64),
                },
                Ok(m_resp) => PreflightCheck {
                    name: "LiteLLM Gateway",
                    status: CheckStatus::Warn,
                    detail: format!(
                        "{base_display} returned HTTP {live_status} (/health/liveliness) & HTTP {} (/v1/models)",
                        m_resp.status()
                    ),
                    latency_ms: Some(started.elapsed().as_millis() as u64),
                },
                Err(err) => PreflightCheck {
                    name: "LiteLLM Gateway",
                    status: CheckStatus::Warn,
                    detail: format!(
                        "{base_display}: {}",
                        truncate_one_line(&err.to_string(), 90)
                    ),
                    latency_ms: Some(started.elapsed().as_millis() as u64),
                },
            }
        }
        Err(err) => PreflightCheck {
            name: "LiteLLM Gateway",
            status: CheckStatus::Warn,
            detail: format!(
                "{base_display}: {}",
                truncate_one_line(&err.to_string(), 90)
            ),
            latency_ms: Some(started.elapsed().as_millis() as u64),
        },
    }
}

async fn probe_stage1_decisions(
    config: &AppConfig,
    litellm: &LiteLlmClient,
    synthetic_rule: &DecisionRule,
    timeout: Duration,
) -> PreflightCheck {
    let started = Instant::now();
    match litellm
        .evaluate_decisions_with_fallback(
            config,
            "startup health check",
            &[synthetic_rule],
            None,
            timeout,
        )
        .await
    {
        Ok(res) => PreflightCheck {
            name: "Stage 1 Decisions",
            status: CheckStatus::Pass,
            detail: format!("{} · {}", res.provider_used.as_str(), res.model_used),
            latency_ms: Some(started.elapsed().as_millis() as u64),
        },
        Err(err) => PreflightCheck {
            name: "Stage 1 Decisions",
            status: CheckStatus::Warn,
            detail: format!(
                "{} ({}) failed: {}",
                config.decision_provider.as_str(),
                config.decision_models.model_for(config.decision_provider),
                truncate_one_line(&err.to_string(), 80)
            ),
            latency_ms: Some(started.elapsed().as_millis() as u64),
        },
    }
}

async fn probe_stage2_judge(
    config: &AppConfig,
    litellm: &LiteLlmClient,
    synthetic_rule: &DecisionRule,
    timeout: Duration,
) -> PreflightCheck {
    if !config.llm_escalation_enabled {
        return PreflightCheck {
            name: "Stage 2 LLM Judge",
            status: CheckStatus::Skip,
            detail: "disabled via LLM_ESCALATION_ENABLED=false".to_string(),
            latency_ms: None,
        };
    }

    let started = Instant::now();
    match litellm
        .escalate_with_llm_judge(
            &config.llm_judge_model,
            config.llm_max_tokens.min(128),
            config.llm_reasoning_effort.as_deref(),
            "startup health check",
            &[(synthetic_rule, Some(0.50))],
            timeout,
        )
        .await
    {
        Ok(_) => PreflightCheck {
            name: "Stage 2 LLM Judge",
            status: CheckStatus::Pass,
            detail: config.llm_judge_model.clone(),
            latency_ms: Some(started.elapsed().as_millis() as u64),
        },
        Err(err) => {
            let fb = match config.llm_failure_fallback {
                LlmFailureFallback::Stage1Score => "fallback=stage1_score",
                LlmFailureFallback::FailureMode => "fallback=failure_mode",
            };
            PreflightCheck {
                name: "Stage 2 LLM Judge",
                status: CheckStatus::Warn,
                detail: format!(
                    "{} ({fb}): {}",
                    config.llm_judge_model,
                    truncate_one_line(&err.to_string(), 70)
                ),
                latency_ms: Some(started.elapsed().as_millis() as u64),
            }
        }
    }
}

pub fn render_startup_banner(
    config: &AppConfig,
    bound_addr: &str,
    effective_console_format: LogFormat,
    report: &PreflightReport,
    use_color: bool,
) -> String {
    let c_bold = if use_color { "\x1b[1m" } else { "" };
    let c_cyan = if use_color { "\x1b[1;36m" } else { "" };
    let c_green = if use_color { "\x1b[32m" } else { "" };
    let c_yellow = if use_color { "\x1b[33m" } else { "" };
    let c_dim = if use_color { "\x1b[2m" } else { "" };
    let c_reset = if use_color { "\x1b[0m" } else { "" };

    let version = env!("CARGO_PKG_VERSION");
    let title = format!("grokbot-guard v{version} — Grok Bot Inference Hook Security Server");
    let rule_width = title.chars().count().max(64) + 4;
    let bar = "─".repeat(rule_width);

    let (static_enf, static_log, dec_enf, dec_log) = rule_counts(config);
    let rotation_count = config.webhook_signing_secrets.len().saturating_sub(1);
    let custom_hdrs = config.custom_auth_headers.len();
    let policy_path = config
        .policy_config_path
        .as_deref()
        .unwrap_or("built-in defaults");
    let reload_str = if config.policy_reload_interval_secs == 0 {
        "off".to_string()
    } else {
        format!("auto / {}s", config.policy_reload_interval_secs)
    };
    let tier0_str = if config.enable_static_patterns {
        format!(
            "{static_enf} enforced, {static_log} log_only · skip_tool_results={}",
            config.policy.skip_tool_results
        )
    } else {
        "disabled (ENABLE_STATIC_PATTERNS=false)".to_string()
    };

    let fallback_providers = if config.decision_fallback_providers.is_empty() {
        "none".to_string()
    } else {
        config
            .decision_fallback_providers
            .iter()
            .map(|p| p.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };

    let stage2_str = if config.llm_escalation_enabled {
        let effort = config.llm_reasoning_effort.as_deref().unwrap_or("default");
        let fb = match config.llm_failure_fallback {
            LlmFailureFallback::Stage1Score => {
                format!("stage1_score >= {:.2}", config.llm_fallback_deny_threshold)
            }
            LlmFailureFallback::FailureMode => "failure_mode".to_string(),
        };
        format!(
            "{} (effort={effort}, timeout={}ms, fallback={fb})",
            config.llm_judge_model, config.llm_timeout_ms
        )
    } else {
        "disabled".to_string()
    };

    let failure_mode_str = match config.failure_mode {
        FailureMode::Http503 => "http_503",
        FailureMode::FailOpenAllow => "fail_open_allow",
    };

    let log_file_str = match &config.log_file {
        Some(path) => format!("{path} ({})", config.log_format.as_str()),
        None => "off".to_string(),
    };

    let mut out = String::new();
    let _ = writeln!(out, "{c_cyan}┌{bar}┐{c_reset}");
    let _ = writeln!(
        out,
        "{c_cyan}│{c_reset}  {c_bold}{title:<width$}{c_reset}{c_cyan}│{c_reset}",
        width = rule_width - 2
    );
    let _ = writeln!(out, "{c_cyan}└{bar}┘{c_reset}");

    let _ = writeln!(out, "  {c_bold}Endpoints & Auth{c_reset}");
    let _ = writeln!(out, "    Listen          {bound_addr}");
    let _ = writeln!(
        out,
        "    Webhook Route   POST /v1/hooks/grokbot (alias: /webhook)"
    );
    let _ = writeln!(out, "    Health Probes   GET  /healthz, /readyz");
    let _ = writeln!(
        out,
        "    Signing Keys    1 primary + {rotation_count} rotation · skew ±{}s · {custom_hdrs} custom header(s)",
        config.max_timestamp_skew_secs
    );

    let _ = writeln!(out);
    let _ = writeln!(out, "  {c_bold}Policy & Pipeline{c_reset}");
    let _ = writeln!(
        out,
        "    Policy File     {policy_path} (hot-reload: {reload_str})"
    );
    let _ = writeln!(out, "    Tier 0 Static   {tier0_str}");
    let _ = writeln!(
        out,
        "    Tier 1 Decision {} -> {} ({dec_enf} enforced, {dec_log} log_only · timeout={}ms · retries={} · fallbacks={fallback_providers})",
        config.decision_provider.as_str(),
        config.decision_models.model_for(config.decision_provider),
        config.decision_timeout_ms,
        config.decision_max_retries
    );
    let _ = writeln!(out, "    Tier 2 Judge    {stage2_str}");
    let _ = writeln!(
        out,
        "    Budget & Mode   deadline={}ms · max_eval_chars={} · failure_mode={failure_mode_str}",
        config.total_deadline_ms, config.policy.max_eval_chars
    );
    let _ = writeln!(
        out,
        "    Telemetry       console={} · file={log_file_str} · frame_content={}",
        effective_console_format.as_str(),
        config.log_frame_content.as_str()
    );

    let _ = writeln!(out);
    let _ = writeln!(out, "  {c_bold}Startup Preflight Checks{c_reset}");
    for check in &report.checks {
        let (badge_color, badge_label) = match check.status {
            CheckStatus::Pass => (c_green, "[✓ PASS]"),
            CheckStatus::Warn => (c_yellow, "[! WARN]"),
            CheckStatus::Skip => (c_dim, "[- SKIP]"),
        };
        let timing = check
            .latency_ms
            .map(|ms| format!(" {c_dim}({ms} ms){c_reset}"))
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "    {badge_color}{badge_label}{c_reset} {:<18} {}{timing}",
            check.name, check.detail
        );
    }

    let _ = writeln!(out);
    let warnings = report.warning_count();
    if warnings == 0 {
        let _ = writeln!(
            out,
            "  {c_green}Ready{c_reset} — accepting signed Grok Bot frames on http://{bound_addr}/v1/hooks/grokbot"
        );
    } else {
        let _ = writeln!(
            out,
            "  {c_yellow}Ready with {warnings} preflight warning(s){c_reset} — server is listening on http://{bound_addr}/v1/hooks/grokbot"
        );
    }

    out
}

pub fn sanitize_url_for_display(url: &str) -> String {
    let Some(scheme_end) = url.find("://") else {
        return url.to_string();
    };
    let after_scheme = scheme_end + 3;
    let authority_end = url[after_scheme..]
        .find(['/', '?', '#'])
        .map_or(url.len(), |i| after_scheme + i);
    let authority = &url[after_scheme..authority_end];
    if let Some(at_pos) = authority.rfind('@') {
        format!(
            "{}{}{}",
            &url[..after_scheme],
            &authority[at_pos + 1..],
            &url[authority_end..]
        )
    } else {
        url.to_string()
    }
}

fn rule_counts(config: &AppConfig) -> (usize, usize, usize, usize) {
    let static_enf = config
        .compiled_policy
        .enabled_static_patterns
        .iter()
        .filter(|p| p.rule.mode == RuleMode::Enforce)
        .count();
    let static_log = config
        .compiled_policy
        .enabled_static_patterns
        .iter()
        .filter(|p| p.rule.mode == RuleMode::LogOnly)
        .count();
    let dec_enf = config
        .policy
        .decision_rules
        .iter()
        .filter(|r| r.enabled && r.mode == RuleMode::Enforce)
        .count();
    let dec_log = config
        .policy
        .decision_rules
        .iter()
        .filter(|r| r.enabled && r.mode == RuleMode::LogOnly)
        .count();
    (static_enf, static_log, dec_enf, dec_log)
}

fn truncate_one_line(s: &str, max_chars: usize) -> String {
    let single_line: String = s
        .chars()
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .collect();
    let count = single_line.chars().count();
    if count <= max_chars {
        single_line
    } else {
        let head: String = single_line.chars().take(max_chars).collect();
        format!("{head}…")
    }
}

#[cfg(test)]
mod tests {
    use super::sanitize_url_for_display;

    #[test]
    fn strips_userinfo_from_url_for_display() {
        assert_eq!(
            sanitize_url_for_display("https://user:secret@litellm.example.com/v1"),
            "https://litellm.example.com/v1"
        );
        assert_eq!(
            sanitize_url_for_display("https://litellm.example.com:4000"),
            "https://litellm.example.com:4000"
        );
    }
}
