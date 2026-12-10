use std::time::Duration;

use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::config::{
    AppConfig, ChoiceOption, DecisionProvider, DecisionRule, QuestionType, ScoreLevel,
};
use crate::litellm::{LiteLlmClient, LiteLlmError};

#[derive(Debug, Serialize)]
struct DecisionsRequest<'a> {
    model: &'a str,
    input: Vec<DecisionInputMessage<'a>>,
    questions: Vec<DecisionQuestion<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    safety_identifier: Option<&'a str>,
}

#[derive(Debug, Serialize)]
struct DecisionInputMessage<'a> {
    #[serde(rename = "type")]
    msg_type: &'static str,
    role: &'static str,
    content: Vec<DecisionInputContent<'a>>,
}

#[derive(Debug, Serialize)]
struct DecisionInputContent<'a> {
    #[serde(rename = "type")]
    content_type: &'static str,
    text: &'a str,
}

#[derive(Debug, Serialize)]
struct DecisionQuestion<'a> {
    #[serde(rename = "type")]
    question_type: &'static str,
    name: &'a str,
    instructions: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    choices: Option<&'a [ChoiceOption]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    levels: Option<&'a [ScoreLevel]>,
}

#[derive(Debug, Deserialize)]
pub struct DecisionsApiResponse {
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub answers: Vec<RawDecisionAnswer>,
}

#[derive(Debug, Deserialize)]
pub struct RawDecisionAnswer {
    #[serde(rename = "type")]
    pub answer_type: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub probability: Option<f64>,
    #[serde(default)]
    pub predicate: Option<f64>,
    #[serde(default)]
    pub noul: Option<f64>,
    #[serde(default)]
    pub choice: Option<serde_json::Value>,
    #[serde(default)]
    pub score: Option<f64>,
    #[serde(default)]
    pub confidence: Option<f64>,
}

#[derive(Debug, Clone)]
pub enum ParsedAnswer {
    Predicate {
        name: String,
        probability: f64,
    },
    Choice {
        name: String,
        choice: serde_json::Value,
        confidence: f64,
    },
    Score {
        name: String,
        score: f64,
        confidence: f64,
    },
    Refusal {
        name: String,
    },
}

#[derive(Debug, Clone)]
pub struct DecisionsCallResult {
    pub provider_used: DecisionProvider,
    pub model_used: String,
    pub answers: Vec<ParsedAnswer>,
}

impl LiteLlmClient {
    /// Evaluate a batch of policy rules against LiteLLM `/v1/decisions`, trying the primary
    /// provider and then any configured fallback providers within `timeout_budget`.
    pub async fn evaluate_decisions_with_fallback(
        &self,
        config: &AppConfig,
        payload_text: &str,
        rules: &[&DecisionRule],
        actor_id: Option<&str>,
        timeout_budget: Duration,
    ) -> Result<DecisionsCallResult, LiteLlmError> {
        if timeout_budget.is_zero() {
            return Err(LiteLlmError::DeadlineExhausted);
        }

        let mut providers = Vec::with_capacity(
            1 + config.decision_max_retries + config.decision_fallback_providers.len(),
        );
        for _ in 0..=config.decision_max_retries {
            providers.push(config.decision_provider);
        }
        for fb in &config.decision_fallback_providers {
            if *fb != config.decision_provider && !providers.contains(fb) {
                providers.push(*fb);
            }
        }

        let started = tokio::time::Instant::now();
        let mut last_err: Option<LiteLlmError> = None;
        let mut skipped_provider: Option<DecisionProvider> = None;

        for (idx, provider) in providers.iter().enumerate() {
            if skipped_provider == Some(*provider) {
                continue;
            }
            let elapsed = started.elapsed();
            let remaining = timeout_budget.saturating_sub(elapsed);
            if remaining.is_zero() || (idx > 0 && remaining < Duration::from_millis(500)) {
                return Err(last_err.unwrap_or(LiteLlmError::DeadlineExhausted));
            }
            let per_attempt = remaining.min(Duration::from_millis(config.decision_timeout_ms));
            let attempt_started = tokio::time::Instant::now();

            match self
                .call_decisions_once(
                    config,
                    *provider,
                    payload_text,
                    rules,
                    actor_id,
                    per_attempt,
                )
                .await
            {
                Ok(res) => return Ok(res),
                Err(err) => {
                    let retryable = is_retryable_error(&err);
                    warn!(
                        provider = provider.as_str(),
                        attempt = idx + 1,
                        elapsed_ms = attempt_started.elapsed().as_millis() as u64,
                        retryable,
                        error = %err,
                        "LiteLLM /v1/decisions call failed"
                    );
                    if !retryable {
                        skipped_provider = Some(*provider);
                    }
                    last_err = Some(err);
                }
            }
        }

        Err(last_err.unwrap_or(LiteLlmError::DeadlineExhausted))
    }

    async fn call_decisions_once(
        &self,
        config: &AppConfig,
        provider: DecisionProvider,
        payload_text: &str,
        rules: &[&DecisionRule],
        actor_id: Option<&str>,
        timeout: Duration,
    ) -> Result<DecisionsCallResult, LiteLlmError> {
        let model = config.decision_models.model_for(provider);

        let questions: Vec<DecisionQuestion<'_>> = rules
            .iter()
            .map(|r| match r.question_type {
                QuestionType::Predicate => DecisionQuestion {
                    question_type: "predicate",
                    name: &r.id,
                    instructions: &r.instructions,
                    choices: None,
                    levels: None,
                },
                QuestionType::Choice => DecisionQuestion {
                    question_type: "choice",
                    name: &r.id,
                    instructions: &r.instructions,
                    choices: Some(&r.choices),
                    levels: None,
                },
                QuestionType::Score => DecisionQuestion {
                    question_type: "score",
                    name: &r.id,
                    instructions: &r.instructions,
                    choices: None,
                    levels: Some(&r.levels),
                },
            })
            .collect();

        // Only OpenAI supports `safety_identifier` without causing 400s on Google/TypeSafe
        // when `drop_params` is false on LiteLLM.
        let safety_identifier = match provider {
            DecisionProvider::OpenAi => actor_id,
            DecisionProvider::Google | DecisionProvider::TypeSafe => None,
        };

        let body = DecisionsRequest {
            model,
            input: vec![DecisionInputMessage {
                msg_type: "message",
                role: "user",
                content: vec![DecisionInputContent {
                    content_type: "input_text",
                    text: payload_text,
                }],
            }],
            questions,
            safety_identifier,
        };

        let url = format!("{}/v1/decisions", self.base_url);
        let mut req = self.http.post(&url).timeout(timeout).json(&body);
        req = self.apply_auth(req);

        if provider == DecisionProvider::TypeSafe && config.typesafe_long_context {
            req = req.header("TypeSafe-Danger-Zone-Long-Context", "true");
        }

        let resp = req.send().await.map_err(LiteLlmError::from_reqwest)?;
        let status = resp.status();
        if !status.is_success() {
            let err_body = resp.text().await.unwrap_or_default();
            return Err(LiteLlmError::HttpStatus {
                status: status.as_u16(),
                body: truncate_err_body(&err_body),
            });
        }

        let parsed_resp: DecisionsApiResponse = resp
            .json()
            .await
            .map_err(|e| LiteLlmError::InvalidResponse(e.to_string()))?;

        if parsed_resp.answers.len() != rules.len() {
            return Err(LiteLlmError::InvalidResponse(format!(
                "expected {} answers, received {}",
                rules.len(),
                parsed_resp.answers.len()
            )));
        }

        let mut parsed_answers = Vec::with_capacity(parsed_resp.answers.len());
        for (rule, raw) in rules.iter().zip(parsed_resp.answers) {
            let name = raw.name.unwrap_or_else(|| rule.id.clone());
            let parsed = match raw.answer_type.as_str() {
                "predicate" | "noul" => {
                    let prob = raw
                        .probability
                        .or(raw.predicate)
                        .or(raw.noul)
                        .ok_or_else(|| {
                            LiteLlmError::InvalidResponse(format!(
                                "predicate answer '{name}' missing probability"
                            ))
                        })?;
                    ParsedAnswer::Predicate {
                        name,
                        probability: prob.clamp(0.0, 1.0),
                    }
                }
                "choice" => ParsedAnswer::Choice {
                    name,
                    choice: raw.choice.unwrap_or(serde_json::Value::Null),
                    confidence: raw.confidence.unwrap_or(0.0).clamp(0.0, 1.0),
                },
                "score" => ParsedAnswer::Score {
                    name,
                    score: raw.score.unwrap_or(0.0),
                    confidence: raw.confidence.unwrap_or(0.0).clamp(0.0, 1.0),
                },
                "refusal" => ParsedAnswer::Refusal { name },
                other => {
                    return Err(LiteLlmError::InvalidResponse(format!(
                        "unexpected answer type '{other}' for '{name}'"
                    )));
                }
            };
            parsed_answers.push(parsed);
        }

        Ok(DecisionsCallResult {
            provider_used: provider,
            model_used: parsed_resp.model.unwrap_or_else(|| model.to_string()),
            answers: parsed_answers,
        })
    }
}

fn is_retryable_error(err: &LiteLlmError) -> bool {
    match err {
        LiteLlmError::Timeout(_) | LiteLlmError::Transport(_) => true,
        LiteLlmError::HttpStatus { status, .. } => *status >= 500 || *status == 429,
        LiteLlmError::DeadlineExhausted | LiteLlmError::InvalidResponse(_) => false,
    }
}

fn truncate_err_body(s: &str) -> String {
    s.chars().take(512).collect()
}
