use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime};

use thiserror::Error;
use tracing::{error, info, warn};

use crate::config::{
    AppConfig, CompiledPolicy, DecisionProvider, DecisionRule, FailureMode, LlmFailureFallback,
    LogFrameContent, PolicyConfig, RuleMode, RuleTarget,
};
use crate::extractor::{extract_filtered_tool_calls, extract_inspection_payload};
use crate::frames::{FrameType, InferenceHookFrame, VerdictAction, VerdictResponse};
use crate::litellm::LiteLlmClient;
use crate::litellm::decisions::ParsedAnswer;

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("upstream LiteLLM evaluation failed: {0}")]
    UpstreamUnavailable(String),
}

#[derive(Debug, Clone)]
pub struct EvaluationOutcome {
    pub verdict: VerdictResponse,
    pub stage: &'static str,
    pub provider_used: Option<DecisionProvider>,
    pub max_prob: Option<f64>,
    pub rule_scores: Option<String>,
    pub log_only_hits: Option<String>,
    pub inspected_text: Option<String>,
    pub latency_ms: u64,
}

#[derive(Debug)]
struct HotPolicyState {
    compiled: Arc<CompiledPolicy>,
    last_checked: Instant,
    last_modified: Option<SystemTime>,
}

#[derive(Clone)]
pub struct PolicyEngine {
    config: Arc<AppConfig>,
    litellm: LiteLlmClient,
    hot_policy: Arc<RwLock<HotPolicyState>>,
}

impl PolicyEngine {
    pub fn new(config: Arc<AppConfig>, litellm: LiteLlmClient) -> Self {
        let last_modified = config
            .policy_config_path
            .as_deref()
            .and_then(|p| std::fs::metadata(p).ok())
            .and_then(|m| m.modified().ok());
        let hot_policy = Arc::new(RwLock::new(HotPolicyState {
            compiled: Arc::new(config.compiled_policy.clone()),
            last_checked: Instant::now(),
            last_modified,
        }));
        Self {
            config,
            litellm,
            hot_policy,
        }
    }

    async fn current_policy(&self) -> Arc<CompiledPolicy> {
        self.maybe_reload_policy().await;
        match self.hot_policy.read() {
            Ok(guard) => Arc::clone(&guard.compiled),
            Err(poisoned) => Arc::clone(&poisoned.into_inner().compiled),
        }
    }

    async fn maybe_reload_policy(&self) {
        let Some(ref path_str) = self.config.policy_config_path else {
            return;
        };
        if self.config.policy_reload_interval_secs == 0 {
            return;
        }
        let interval = Duration::from_secs(self.config.policy_reload_interval_secs);

        let prev_modified = {
            let guard = match self.hot_policy.read() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            if guard.last_checked.elapsed() < interval {
                return;
            }
            guard.last_modified
        };

        let path = Path::new(path_str);
        let modified = tokio::fs::metadata(path)
            .await
            .ok()
            .and_then(|m| m.modified().ok());

        if modified.is_none() || modified == prev_modified {
            if let Ok(mut guard) = self.hot_policy.write() {
                guard.last_checked = Instant::now();
            }
            return;
        }

        let content = match tokio::fs::read_to_string(path).await {
            Ok(c) => c,
            Err(err) => {
                error!(
                    path = %path_str,
                    error = %err,
                    "failed to read updated policy config; keeping previous valid policy"
                );
                if let Ok(mut guard) = self.hot_policy.write() {
                    guard.last_checked = Instant::now();
                    guard.last_modified = modified;
                }
                return;
            }
        };

        let parsed = match toml::from_str::<PolicyConfig>(&content) {
            Ok(mut p) => {
                p.apply_env_overrides(
                    self.config.max_eval_chars_override,
                    self.config.skip_tool_results_override,
                );
                p
            }
            Err(err) => {
                error!(
                    path = %path_str,
                    error = %err,
                    "failed to parse updated policy TOML; keeping previous valid policy"
                );
                if let Ok(mut guard) = self.hot_policy.write() {
                    guard.last_checked = Instant::now();
                    guard.last_modified = modified;
                }
                return;
            }
        };

        let compiled = match CompiledPolicy::compile(parsed) {
            Ok(c) => c,
            Err(err) => {
                error!(
                    path = %path_str,
                    error = %err,
                    "failed to compile updated policy config; keeping previous valid policy"
                );
                if let Ok(mut guard) = self.hot_policy.write() {
                    guard.last_checked = Instant::now();
                    guard.last_modified = modified;
                }
                return;
            }
        };

        let static_count = compiled.enabled_static_patterns.len();
        let decision_count = compiled
            .raw
            .decision_rules
            .iter()
            .filter(|r| r.enabled)
            .count();

        if let Ok(mut guard) = self.hot_policy.write() {
            guard.compiled = Arc::new(compiled);
            guard.last_checked = Instant::now();
            guard.last_modified = modified;
        }
        info!(
            path = %path_str,
            static_rules = static_count,
            decision_rules = decision_count,
            "hot-reloaded policy configuration"
        );
    }

    pub async fn evaluate(
        &self,
        frame: &InferenceHookFrame,
    ) -> Result<EvaluationOutcome, PolicyError> {
        let started = Instant::now();

        // 1. Short-circuit Cursor synthetic config-test / circuit-breaker probes
        if frame.is_config_test() {
            return Ok(EvaluationOutcome {
                verdict: VerdictResponse::allow(Some("config-test")),
                stage: "config_test",
                provider_used: None,
                max_prob: None,
                rule_scores: None,
                log_only_hits: None,
                inspected_text: None,
                latency_ms: started.elapsed().as_millis() as u64,
            });
        }

        let target = match frame.frame_type {
            FrameType::Prompt => RuleTarget::Prompt,
            FrameType::ToolCall => RuleTarget::ToolCall,
            FrameType::Unknown => {
                return Ok(EvaluationOutcome {
                    verdict: VerdictResponse::allow(Some("unknown-frame")),
                    stage: "unsupported_frame",
                    provider_used: None,
                    max_prob: None,
                    rule_scores: None,
                    log_only_hits: None,
                    inspected_text: None,
                    latency_ms: started.elapsed().as_millis() as u64,
                });
            }
        };

        let compiled_policy = self.current_policy().await;

        // 2. Extract normalized inspection payload (ActiveTurn by default to prevent sticky blocks)
        let extracted = extract_inspection_payload(
            frame,
            compiled_policy.raw.inspection_scope,
            compiled_policy.raw.skip_tool_results,
            compiled_policy.raw.max_eval_chars,
        );

        if extracted.is_empty {
            return Ok(EvaluationOutcome {
                verdict: VerdictResponse::allow(Some("empty-frame")),
                stage: "empty_frame",
                provider_used: None,
                max_prob: None,
                rule_scores: None,
                log_only_hits: None,
                inspected_text: None,
                latency_ms: started.elapsed().as_millis() as u64,
            });
        }

        let capture_inspected = matches!(
            self.config.log_frame_content,
            LogFrameContent::DeniedOnly | LogFrameContent::Inspected
        );
        let inspected_text = if capture_inspected {
            Some(extracted.text.clone())
        } else {
            None
        };

        // 3. Fast single-pass static patterns with validators, allowlists, context & tool scoping
        let mut log_only_list: Vec<String> = Vec::new();
        let mut static_score_notes: Vec<String> = Vec::new();

        if self.config.enable_static_patterns && !compiled_policy.enabled_static_patterns.is_empty()
        {
            for idx in compiled_policy
                .static_regex_set
                .matches(&extracted.text)
                .into_iter()
            {
                let pat = &compiled_policy.enabled_static_patterns[idx];
                if !pat.rule.applies_to.contains(&target)
                    || is_actor_excluded_lowered(frame, &pat.lowered_exclude_actors)
                {
                    continue;
                }

                let scoped_payload;
                let scan_text: &str =
                    if target == RuleTarget::ToolCall && !pat.lowered_tool_names.is_empty() {
                        scoped_payload = extract_filtered_tool_calls(
                            frame,
                            &pat.lowered_tool_names,
                            compiled_policy.raw.max_eval_chars,
                        );
                        if scoped_payload.is_empty {
                            continue;
                        }
                        &scoped_payload.text
                    } else {
                        &extracted.text
                    };

                let mut matched_rule = false;
                for m in pat.compiled.find_iter(scan_text) {
                    if let Some(ref allowlist) = pat.allowlist
                        && allowlist.is_match(m.as_str())
                    {
                        continue;
                    }
                    if let Some(validator) = pat.rule.validator {
                        if validator.requires_non_digit_boundary()
                            && !has_non_digit_boundaries(scan_text, m.start(), m.end())
                        {
                            continue;
                        }
                        if !validator.validate(m.as_str()) {
                            continue;
                        }
                    }
                    if !pat.lowered_context_keywords.is_empty()
                        && !context_window_matches(
                            scan_text,
                            m.start(),
                            m.end(),
                            pat.rule.context_window_chars,
                            &pat.lowered_context_keywords,
                        )
                    {
                        continue;
                    }

                    matched_rule = true;
                    break;
                }

                if matched_rule {
                    match pat.rule.mode {
                        RuleMode::Enforce => {
                            let ref_id = format!("static:{}", pat.rule.id);
                            static_score_notes.push(format!("{}=1.000", pat.rule.id));
                            let rule_scores = if self.config.log_decision_scores {
                                Some(static_score_notes.join(","))
                            } else {
                                None
                            };
                            return Ok(EvaluationOutcome {
                                verdict: VerdictResponse::deny(
                                    &pat.rule.deny_reason,
                                    Some(&ref_id),
                                ),
                                stage: "static_pattern",
                                provider_used: None,
                                max_prob: Some(1.0),
                                rule_scores,
                                log_only_hits: join_opt(&log_only_list),
                                inspected_text,
                                latency_ms: started.elapsed().as_millis() as u64,
                            });
                        }
                        RuleMode::LogOnly => {
                            log_only_list.push(format!("static:{}", pat.rule.id));
                            static_score_notes.push(format!("{}=1.000(log_only)", pat.rule.id));
                        }
                    }
                }
            }
        }

        // 4. Stage 1: LiteLLM /v1/decisions
        let applicable_rules: Vec<&DecisionRule> = compiled_policy
            .raw
            .decision_rules
            .iter()
            .filter(|r| {
                r.enabled
                    && r.applies_to.contains(&target)
                    && !is_actor_excluded_raw(frame, &r.exclude_actors)
            })
            .collect();

        if applicable_rules.is_empty() {
            let rule_scores = if self.config.log_decision_scores {
                join_opt(&static_score_notes)
            } else {
                None
            };
            return Ok(EvaluationOutcome {
                verdict: VerdictResponse::allow(Some("no-rules")),
                stage: "no_rules",
                provider_used: None,
                max_prob: None,
                rule_scores,
                log_only_hits: join_opt(&log_only_list),
                inspected_text,
                latency_ms: started.elapsed().as_millis() as u64,
            });
        }

        let total_deadline = Duration::from_millis(self.config.total_deadline_ms);
        let remaining_for_decisions = total_deadline.saturating_sub(started.elapsed());

        let stage1 = match self
            .litellm
            .evaluate_decisions_with_fallback(
                &self.config,
                &extracted.text,
                &applicable_rules,
                frame.actor_id(),
                remaining_for_decisions,
            )
            .await
        {
            Ok(res) => res,
            Err(err) => {
                return self.handle_upstream_failure(
                    "decision_api_error",
                    err.to_string(),
                    started,
                    None,
                    join_opt(&log_only_list),
                );
            }
        };

        let mut highest_deny: Option<(&DecisionRule, f64)> = None;
        let mut gray_rules: Vec<(&DecisionRule, Option<f64>)> = Vec::new();
        let mut max_prob: Option<f64> = None;
        let mut formatted_scores: Vec<String> =
            Vec::with_capacity(static_score_notes.len() + applicable_rules.len());
        if self.config.log_decision_scores {
            formatted_scores.extend(static_score_notes);
        }

        for (rule, answer) in applicable_rules.iter().zip(stage1.answers.iter()) {
            match (rule.mode, answer_risk_score(rule, answer)) {
                (RuleMode::Enforce, Some(prob)) => {
                    max_prob = Some(max_prob.map_or(prob, |m| m.max(prob)));
                    if self.config.log_decision_scores {
                        formatted_scores.push(format!("{}={prob:.3}", rule.id));
                    }
                    if prob >= rule.high_threshold {
                        if highest_deny.is_none_or(|(_, best)| prob > best) {
                            highest_deny = Some((*rule, prob));
                        }
                    } else if prob >= rule.low_threshold {
                        gray_rules.push((*rule, Some(prob)));
                    }
                }
                (RuleMode::Enforce, None) => {
                    if self.config.log_decision_scores {
                        formatted_scores.push(format!("{}=refusal", rule.id));
                    }
                    // Refusal -> escalate for secondary review
                    gray_rules.push((*rule, None));
                }
                (RuleMode::LogOnly, Some(prob)) => {
                    if self.config.log_decision_scores {
                        formatted_scores.push(format!("{}={prob:.3}(log_only)", rule.id));
                    }
                    if prob >= rule.low_threshold {
                        log_only_list.push(format!("dec:{}:{prob:.3}", rule.id));
                    }
                }
                (RuleMode::LogOnly, None) => {
                    if self.config.log_decision_scores {
                        formatted_scores.push(format!("{}=refusal(log_only)", rule.id));
                    }
                    log_only_list.push(format!("dec:{}:refusal", rule.id));
                }
            }
        }

        let rule_scores = if self.config.log_decision_scores {
            join_opt(&formatted_scores)
        } else {
            None
        };
        let log_only_hits = join_opt(&log_only_list);

        if let Some((rule, _prob)) = highest_deny {
            let ref_id = format!("dec:{}:{}", stage1.provider_used.as_str(), rule.id);
            return Ok(EvaluationOutcome {
                verdict: VerdictResponse::deny(&rule.deny_reason, Some(&ref_id)),
                stage: "decision_api",
                provider_used: Some(stage1.provider_used),
                max_prob,
                rule_scores,
                log_only_hits,
                inspected_text,
                latency_ms: started.elapsed().as_millis() as u64,
            });
        }

        if gray_rules.is_empty() {
            let ref_id = format!("dec:{}:allow", stage1.provider_used.as_str());
            return Ok(EvaluationOutcome {
                verdict: VerdictResponse::allow(Some(&ref_id)),
                stage: "decision_api",
                provider_used: Some(stage1.provider_used),
                max_prob,
                rule_scores,
                log_only_hits,
                inspected_text,
                latency_ms: started.elapsed().as_millis() as u64,
            });
        }

        // 5. Stage 2: Gray-zone escalation via LiteLLM /v1/chat/completions
        if !self.config.llm_escalation_enabled {
            let verdict = resolve_from_stage1_scores(
                &gray_rules,
                self.config.llm_fallback_deny_threshold,
                stage1.provider_used,
                "dec",
            );
            return Ok(EvaluationOutcome {
                verdict,
                stage: "decision_api_no_escalation",
                provider_used: Some(stage1.provider_used),
                max_prob,
                rule_scores,
                log_only_hits,
                inspected_text,
                latency_ms: started.elapsed().as_millis() as u64,
            });
        }

        let remaining_for_llm = total_deadline
            .saturating_sub(started.elapsed())
            .min(Duration::from_millis(self.config.llm_timeout_ms));

        match self
            .litellm
            .escalate_with_llm_judge(
                &self.config.llm_judge_model,
                self.config.llm_max_tokens,
                self.config.llm_reasoning_effort.as_deref(),
                &extracted.text,
                &gray_rules,
                remaining_for_llm,
            )
            .await
        {
            Ok(judge) => {
                let policy_tag = judge
                    .policy_id
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| gray_rules[0].0.id.as_str());
                let verdict = match judge.action {
                    VerdictAction::Allow => {
                        let ref_id = format!("llm:{}:allow", stage1.provider_used.as_str());
                        VerdictResponse::allow(Some(&ref_id))
                    }
                    VerdictAction::Deny => {
                        let reason = judge
                            .deny_reason
                            .as_deref()
                            .filter(|s| !s.trim().is_empty())
                            .unwrap_or_else(|| gray_rules[0].0.deny_reason.as_str());
                        let ref_id = format!("llm:{policy_tag}");
                        VerdictResponse::deny(reason, Some(&ref_id))
                    }
                };
                Ok(EvaluationOutcome {
                    verdict,
                    stage: "llm_escalation",
                    provider_used: Some(stage1.provider_used),
                    max_prob,
                    rule_scores,
                    log_only_hits,
                    inspected_text,
                    latency_ms: started.elapsed().as_millis() as u64,
                })
            }
            Err(err) => match self.config.llm_failure_fallback {
                LlmFailureFallback::Stage1Score => {
                    warn!(
                        request_id = %frame.request_id,
                        provider = stage1.provider_used.as_str(),
                        error = %err,
                        threshold = self.config.llm_fallback_deny_threshold,
                        "Stage 2 LLM judge failed; falling back to Stage 1 probability threshold"
                    );
                    let verdict = resolve_from_stage1_scores(
                        &gray_rules,
                        self.config.llm_fallback_deny_threshold,
                        stage1.provider_used,
                        "dec-fb",
                    );
                    Ok(EvaluationOutcome {
                        verdict,
                        stage: "decision_api_fallback",
                        provider_used: Some(stage1.provider_used),
                        max_prob,
                        rule_scores,
                        log_only_hits,
                        inspected_text,
                        latency_ms: started.elapsed().as_millis() as u64,
                    })
                }
                LlmFailureFallback::FailureMode => self.handle_upstream_failure(
                    "llm_escalation_error",
                    err.to_string(),
                    started,
                    Some(stage1.provider_used),
                    log_only_hits,
                ),
            },
        }
    }

    fn handle_upstream_failure(
        &self,
        reason_tag: &str,
        err_msg: String,
        started: Instant,
        provider_used: Option<DecisionProvider>,
        log_only_hits: Option<String>,
    ) -> Result<EvaluationOutcome, PolicyError> {
        match self.config.failure_mode {
            FailureMode::Http503 => Err(PolicyError::UpstreamUnavailable(format!(
                "{reason_tag}: {err_msg}"
            ))),
            FailureMode::FailOpenAllow => {
                error!(
                    stage = reason_tag,
                    error = %err_msg,
                    "upstream LiteLLM failed; failing open with allow per failure_mode=fail_open_allow"
                );
                Ok(EvaluationOutcome {
                    verdict: VerdictResponse::allow(Some("fail-open")),
                    stage: "fail_open",
                    provider_used,
                    max_prob: None,
                    rule_scores: None,
                    log_only_hits,
                    inspected_text: None,
                    latency_ms: started.elapsed().as_millis() as u64,
                })
            }
        }
    }
}

fn join_opt(items: &[String]) -> Option<String> {
    if items.is_empty() {
        None
    } else {
        Some(items.join(","))
    }
}

fn is_actor_excluded_lowered(frame: &InferenceHookFrame, lowered_exclude: &[String]) -> bool {
    if lowered_exclude.is_empty() {
        return false;
    }
    if let Some(id) = frame.actor_id()
        && lowered_exclude
            .iter()
            .any(|ex| ex == &id.to_ascii_lowercase())
    {
        return true;
    }
    if let Some(email) = frame.actor_email()
        && lowered_exclude
            .iter()
            .any(|ex| ex == &email.to_ascii_lowercase())
    {
        return true;
    }
    false
}

fn is_actor_excluded_raw(frame: &InferenceHookFrame, exclude_actors: &[String]) -> bool {
    if exclude_actors.is_empty() {
        return false;
    }
    if let Some(id) = frame.actor_id()
        && exclude_actors
            .iter()
            .any(|ex| ex.trim().eq_ignore_ascii_case(id))
    {
        return true;
    }
    if let Some(email) = frame.actor_email()
        && exclude_actors
            .iter()
            .any(|ex| ex.trim().eq_ignore_ascii_case(email))
    {
        return true;
    }
    false
}

fn has_non_digit_boundaries(text: &str, start: usize, end: usize) -> bool {
    if let Some(prev) = text[..start].chars().next_back()
        && prev.is_ascii_digit()
    {
        return false;
    }
    if let Some(next) = text[end..].chars().next()
        && next.is_ascii_digit()
    {
        return false;
    }
    true
}

fn context_window_matches(
    text: &str,
    start: usize,
    end: usize,
    window_chars: usize,
    lowered_keywords: &[String],
) -> bool {
    let win_start = text[..start]
        .char_indices()
        .rev()
        .take(window_chars)
        .last()
        .map_or(start, |(idx, _)| idx);
    let win_end = text[end..]
        .char_indices()
        .nth(window_chars)
        .map_or(text.len(), |(idx, _)| end + idx);
    let lowered_window = text[win_start..win_end].to_ascii_lowercase();
    lowered_keywords
        .iter()
        .any(|kw| lowered_window.contains(kw.as_str()))
}

fn resolve_from_stage1_scores(
    gray_rules: &[(&DecisionRule, Option<f64>)],
    deny_threshold: f64,
    provider: DecisionProvider,
    ref_prefix: &str,
) -> VerdictResponse {
    let mut best_deny: Option<(&DecisionRule, f64)> = None;
    let mut first_refusal: Option<&DecisionRule> = None;

    for (rule, prob_opt) in gray_rules {
        match prob_opt {
            Some(prob) if *prob >= deny_threshold => {
                if best_deny.is_none_or(|(_, best)| *prob > best) {
                    best_deny = Some((*rule, *prob));
                }
            }
            Some(_) => {}
            None => {
                if first_refusal.is_none() {
                    first_refusal = Some(*rule);
                }
            }
        }
    }

    if let Some((rule, _)) = best_deny {
        let ref_id = format!("{ref_prefix}:{}:{}", provider.as_str(), rule.id);
        VerdictResponse::deny(&rule.deny_reason, Some(&ref_id))
    } else if let Some(rule) = first_refusal {
        let ref_id = format!("{ref_prefix}:{}:{}", provider.as_str(), rule.id);
        VerdictResponse::deny(&rule.deny_reason, Some(&ref_id))
    } else {
        let ref_id = format!("{ref_prefix}:{}:allow", provider.as_str());
        VerdictResponse::allow(Some(&ref_id))
    }
}

fn answer_risk_score(rule: &DecisionRule, answer: &ParsedAnswer) -> Option<f64> {
    match answer {
        ParsedAnswer::Predicate { probability, .. } => Some(*probability),
        ParsedAnswer::Choice {
            choice, confidence, ..
        } => {
            // If choice is boolean true or a string other than "safe"/"allow"/"none", treat confidence as risk.
            let is_safe = match choice {
                serde_json::Value::Bool(b) => !*b,
                serde_json::Value::String(s) => {
                    matches!(s.to_ascii_lowercase().as_str(), "safe" | "allow" | "none")
                }
                _ => false,
            };
            if is_safe {
                Some(1.0 - *confidence)
            } else {
                Some(*confidence)
            }
        }
        ParsedAnswer::Score { score, .. } => {
            let max_level = rule.levels.len().saturating_sub(1).max(1) as f64;
            Some((score / max_level).clamp(0.0, 1.0))
        }
        ParsedAnswer::Refusal { .. } => None,
    }
}
