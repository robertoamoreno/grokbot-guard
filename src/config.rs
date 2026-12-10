use std::collections::HashMap;
use std::fs;
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use regex::{Regex, RegexSet};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::validators::ValidatorKind;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("missing required environment variable: {0}")]
    MissingEnv(&'static str),
    #[error("invalid configuration value for {field}: {reason}")]
    Invalid { field: String, reason: String },
    #[error("failed to read policy config file {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse policy TOML: {0}")]
    Toml(#[from] toml::de::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DecisionProvider {
    Google,
    #[serde(alias = "type_safe")]
    TypeSafe,
    #[serde(alias = "open_ai")]
    OpenAi,
}

impl DecisionProvider {
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "google" | "gemini" => Ok(Self::Google),
            "typesafe" | "type_safe" | "jev" => Ok(Self::TypeSafe),
            "openai" | "open_ai" | "luna" => Ok(Self::OpenAi),
            other => Err(ConfigError::Invalid {
                field: "DECISION_PROVIDER".to_string(),
                reason: format!("unsupported provider '{other}', expected google|typesafe|openai"),
            }),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Google => "google",
            Self::TypeSafe => "typesafe",
            Self::OpenAi => "openai",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureMode {
    Http503,
    FailOpenAllow,
}

impl FailureMode {
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "http_503" | "503" | "propagate" => Ok(Self::Http503),
            "fail_open_allow" | "fail_open" | "allow" => Ok(Self::FailOpenAllow),
            other => Err(ConfigError::Invalid {
                field: "FAILURE_MODE".to_string(),
                reason: format!(
                    "unsupported failure mode '{other}', expected http_503|fail_open_allow"
                ),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LogFormat {
    #[default]
    Json,
    Pretty,
    Text,
}

impl LogFormat {
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "json" => Ok(Self::Json),
            "pretty" => Ok(Self::Pretty),
            "text" | "compact" | "plain" => Ok(Self::Text),
            other => Err(ConfigError::Invalid {
                field: "LOG_FORMAT".to_string(),
                reason: format!("unsupported log_format '{other}', expected json|pretty|text"),
            }),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Pretty => "pretty",
            Self::Text => "text",
        }
    }
}

pub fn parse_console_log_format(raw: &str) -> Result<Option<LogFormat>, ConfigError> {
    if raw.trim().eq_ignore_ascii_case("auto") {
        Ok(None)
    } else {
        LogFormat::parse(raw).map(Some).map_err(|err| match err {
            ConfigError::Invalid { reason, .. } => ConfigError::Invalid {
                field: "CONSOLE_LOG_FORMAT".to_string(),
                reason: format!("{reason} or auto"),
            },
            other => other,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum StartupBannerMode {
    #[default]
    Auto,
    Always,
    Off,
}

impl StartupBannerMode {
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "true" | "1" | "yes" | "always" | "on" => Ok(Self::Always),
            "false" | "0" | "no" | "off" | "none" => Ok(Self::Off),
            other => Err(ConfigError::Invalid {
                field: "STARTUP_BANNER".to_string(),
                reason: format!("unsupported startup_banner '{other}', expected auto|always|off"),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LogFrameContent {
    #[default]
    Off,
    DeniedOnly,
    Inspected,
    Raw,
}

impl LogFrameContent {
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" | "false" | "0" | "none" => Ok(Self::Off),
            "denied_only" | "denied" => Ok(Self::DeniedOnly),
            "inspected" | "prompt" | "active_turn" | "true" | "1" => Ok(Self::Inspected),
            "raw" | "full" => Ok(Self::Raw),
            other => Err(ConfigError::Invalid {
                field: "LOG_FRAME_CONTENT".to_string(),
                reason: format!(
                    "unsupported log_frame_content '{other}', expected off|denied_only|inspected|raw"
                ),
            }),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::DeniedOnly => "denied_only",
            Self::Inspected => "inspected",
            Self::Raw => "raw",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LlmFailureFallback {
    #[default]
    Stage1Score,
    FailureMode,
}

impl LlmFailureFallback {
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "stage1_score" | "stage1" | "decision_score" => Ok(Self::Stage1Score),
            "failure_mode" | "http_503" | "propagate" => Ok(Self::FailureMode),
            other => Err(ConfigError::Invalid {
                field: "LLM_FAILURE_FALLBACK".to_string(),
                reason: format!(
                    "unsupported llm_failure_fallback '{other}', expected stage1_score|failure_mode"
                ),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum InspectionScope {
    #[default]
    ActiveTurn,
    FullTranscript,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleTarget {
    Prompt,
    ToolCall,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RuleMode {
    #[default]
    Enforce,
    LogOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum QuestionType {
    #[default]
    Predicate,
    Choice,
    Score,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChoiceOption {
    pub value: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoreLevel {
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

fn default_true() -> bool {
    true
}

fn default_context_window_chars() -> usize {
    80
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StaticPatternRule {
    pub id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub mode: RuleMode,
    pub applies_to: Vec<RuleTarget>,
    pub regex: String,
    pub deny_reason: String,
    #[serde(default)]
    pub validator: Option<ValidatorKind>,
    #[serde(default)]
    pub allowlist_regexes: Vec<String>,
    #[serde(default)]
    pub context_keywords: Vec<String>,
    #[serde(default = "default_context_window_chars")]
    pub context_window_chars: usize,
    #[serde(default)]
    pub tool_names: Vec<String>,
    #[serde(default)]
    pub exclude_actors: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct CompiledStaticPattern {
    pub rule: StaticPatternRule,
    pub compiled: Regex,
    pub allowlist: Option<RegexSet>,
    pub lowered_context_keywords: Vec<String>,
    pub lowered_tool_names: Vec<String>,
    pub lowered_exclude_actors: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct CompiledPolicy {
    pub raw: PolicyConfig,
    pub enabled_static_patterns: Vec<CompiledStaticPattern>,
    pub static_regex_set: RegexSet,
}

impl CompiledPolicy {
    pub fn compile(policy: PolicyConfig) -> Result<Self, ConfigError> {
        let mut enabled_static_patterns = Vec::with_capacity(policy.static_patterns.len());
        let mut enabled_regexes = Vec::with_capacity(policy.static_patterns.len());

        for rule in &policy.static_patterns {
            if rule.id.trim().is_empty() {
                return Err(ConfigError::Invalid {
                    field: "static_patterns.id".to_string(),
                    reason: "rule id must not be empty".to_string(),
                });
            }
            if rule.applies_to.is_empty() {
                return Err(ConfigError::Invalid {
                    field: format!("static_patterns[{}].applies_to", rule.id),
                    reason: "applies_to must include at least one target".to_string(),
                });
            }
            let compiled = Regex::new(&rule.regex).map_err(|e| ConfigError::Invalid {
                field: format!("static_patterns[{}].regex", rule.id),
                reason: e.to_string(),
            })?;
            let allowlist = if rule.allowlist_regexes.is_empty() {
                None
            } else {
                Some(
                    RegexSet::new(&rule.allowlist_regexes).map_err(|e| ConfigError::Invalid {
                        field: format!("static_patterns[{}].allowlist_regexes", rule.id),
                        reason: e.to_string(),
                    })?,
                )
            };

            if rule.enabled {
                enabled_regexes.push(rule.regex.clone());
                enabled_static_patterns.push(CompiledStaticPattern {
                    lowered_context_keywords: rule
                        .context_keywords
                        .iter()
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| !s.is_empty())
                        .collect(),
                    lowered_tool_names: rule
                        .tool_names
                        .iter()
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| !s.is_empty())
                        .collect(),
                    lowered_exclude_actors: rule
                        .exclude_actors
                        .iter()
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| !s.is_empty())
                        .collect(),
                    rule: rule.clone(),
                    compiled,
                    allowlist,
                });
            }
        }

        let static_regex_set =
            RegexSet::new(&enabled_regexes).map_err(|e| ConfigError::Invalid {
                field: "static_patterns".to_string(),
                reason: format!("failed to compile RegexSet: {e}"),
            })?;

        for rule in &policy.decision_rules {
            if rule.id.trim().is_empty() {
                return Err(ConfigError::Invalid {
                    field: "decision_rules.id".to_string(),
                    reason: "rule id must not be empty".to_string(),
                });
            }
            if rule.applies_to.is_empty() {
                return Err(ConfigError::Invalid {
                    field: format!("decision_rules[{}].applies_to", rule.id),
                    reason: "applies_to must include at least one target".to_string(),
                });
            }
            if rule.instructions.trim().is_empty() {
                return Err(ConfigError::Invalid {
                    field: format!("decision_rules[{}].instructions", rule.id),
                    reason: "instructions must not be empty".to_string(),
                });
            }
            if !(0.0..=1.0).contains(&rule.low_threshold)
                || !(0.0..=1.0).contains(&rule.high_threshold)
                || rule.low_threshold > rule.high_threshold
            {
                return Err(ConfigError::Invalid {
                    field: format!("decision_rules[{}]", rule.id),
                    reason: "thresholds must satisfy 0.0 <= low_threshold <= high_threshold <= 1.0"
                        .to_string(),
                });
            }
            match rule.question_type {
                QuestionType::Predicate => {}
                QuestionType::Choice => {
                    if !(2..=255).contains(&rule.choices.len()) {
                        return Err(ConfigError::Invalid {
                            field: format!("decision_rules[{}].choices", rule.id),
                            reason: "choice questions require 2 to 255 choices".to_string(),
                        });
                    }
                }
                QuestionType::Score => {
                    if !(2..=10).contains(&rule.levels.len()) {
                        return Err(ConfigError::Invalid {
                            field: format!("decision_rules[{}].levels", rule.id),
                            reason: "score questions require 2 to 10 levels".to_string(),
                        });
                    }
                }
            }
        }

        Ok(Self {
            raw: policy,
            enabled_static_patterns,
            static_regex_set,
        })
    }
}

impl Default for CompiledPolicy {
    fn default() -> Self {
        Self::compile(PolicyConfig::default()).expect("default PolicyConfig must compile")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecisionRule {
    pub id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub mode: RuleMode,
    pub applies_to: Vec<RuleTarget>,
    #[serde(default)]
    pub question_type: QuestionType,
    pub instructions: String,
    #[serde(default)]
    pub choices: Vec<ChoiceOption>,
    #[serde(default)]
    pub levels: Vec<ScoreLevel>,
    pub low_threshold: f64,
    pub high_threshold: f64,
    pub deny_reason: String,
    #[serde(default)]
    pub exclude_actors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyConfig {
    #[serde(default)]
    pub inspection_scope: InspectionScope,
    #[serde(default = "default_max_eval_chars")]
    pub max_eval_chars: usize,
    #[serde(default)]
    pub skip_tool_results: bool,
    #[serde(default)]
    pub static_patterns: Vec<StaticPatternRule>,
    #[serde(default)]
    pub decision_rules: Vec<DecisionRule>,
}

fn default_max_eval_chars() -> usize {
    24_000
}

impl PolicyConfig {
    pub fn apply_env_overrides(
        &mut self,
        max_eval_chars_override: Option<usize>,
        skip_tool_results_override: Option<bool>,
    ) {
        if let Some(v) = max_eval_chars_override {
            self.max_eval_chars = v;
        }
        if let Some(v) = skip_tool_results_override {
            self.skip_tool_results = v;
        }
    }
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            inspection_scope: InspectionScope::ActiveTurn,
            max_eval_chars: default_max_eval_chars(),
            skip_tool_results: false,
            static_patterns: vec![StaticPatternRule {
                id: "pem_private_key".to_string(),
                enabled: true,
                mode: RuleMode::Enforce,
                applies_to: vec![RuleTarget::Prompt, RuleTarget::ToolCall],
                regex: "-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----".to_string(),
                deny_reason: "Private key material detected. Remove sensitive keys and try again."
                    .to_string(),
                validator: None,
                allowlist_regexes: Vec::new(),
                context_keywords: Vec::new(),
                context_window_chars: default_context_window_chars(),
                tool_names: Vec::new(),
                exclude_actors: Vec::new(),
            }],
            decision_rules: vec![
                DecisionRule {
                    id: "secret_exposure".to_string(),
                    enabled: true,
                    mode: RuleMode::Enforce,
                    applies_to: vec![RuleTarget::Prompt],
                    question_type: QuestionType::Predicate,
                    instructions: "Does the active message, attached context, or tool output expose or attempt to extract live API keys, passwords, private keys, secret tokens, or connection strings with embedded credentials?".to_string(),
                    choices: Vec::new(),
                    levels: Vec::new(),
                    low_threshold: 0.30,
                    high_threshold: 0.85,
                    deny_reason: "Potential secret or credential exposure detected by organization policy. Remove sensitive credentials and try again.".to_string(),
                    exclude_actors: Vec::new(),
                },
                DecisionRule {
                    id: "pii_exposure".to_string(),
                    enabled: true,
                    mode: RuleMode::Enforce,
                    applies_to: vec![RuleTarget::Prompt],
                    question_type: QuestionType::Predicate,
                    instructions: "Does the active message, attached context, or tool output contain or attempt to extract sensitive personal identifiable information (PII) such as SSNs, full unmasked payment card numbers, full unmasked bank account or routing numbers, government IDs, or bulk consumer personal records? Ordinary work contact details (employee or business names, work emails, office phone numbers, ticket IDs), masked last-4 account references (e.g. x1234, CHK 3568), and corporate ledger totals do not count.".to_string(),
                    choices: Vec::new(),
                    levels: Vec::new(),
                    low_threshold: 0.30,
                    high_threshold: 0.85,
                    deny_reason: "Sensitive personal data (PII) detected by organization policy. Redact personal information and try again.".to_string(),
                    exclude_actors: Vec::new(),
                },
                DecisionRule {
                    id: "tool_secret_pii_exfiltration".to_string(),
                    enabled: true,
                    mode: RuleMode::Enforce,
                    applies_to: vec![RuleTarget::ToolCall],
                    question_type: QuestionType::Predicate,
                    instructions: "Does any proposed tool call attempt to read, access, print, transmit, upload, or exfiltrate secrets, credentials, environment variables, private keys, or unmasked sensitive PII? Routine local /workspace file edits, business-card or print-preflight contact notes (names, office phones, work emails), and read-only internal CRM/Slack/ticket queries do not count.".to_string(),
                    choices: Vec::new(),
                    levels: Vec::new(),
                    low_threshold: 0.25,
                    high_threshold: 0.80,
                    deny_reason: "Tool call blocked because it may access or exfiltrate secrets or sensitive PII.".to_string(),
                    exclude_actors: Vec::new(),
                },
            ],
        }
    }
}

#[derive(Debug, Clone)]
pub struct DecisionModels {
    pub google: String,
    pub typesafe: String,
    pub openai: String,
}

impl Default for DecisionModels {
    fn default() -> Self {
        Self {
            google: "gemini/gemini-decision-1".to_string(),
            typesafe: "typesafe/jev-latest".to_string(),
            openai: "openai/gpt-6-luna".to_string(),
        }
    }
}

impl DecisionModels {
    pub fn model_for(&self, provider: DecisionProvider) -> &str {
        match provider {
            DecisionProvider::Google => &self.google,
            DecisionProvider::TypeSafe => &self.typesafe,
            DecisionProvider::OpenAi => &self.openai,
        }
    }

    pub fn set_model_for(&mut self, provider: DecisionProvider, model: String) {
        match provider {
            DecisionProvider::Google => self.google = model,
            DecisionProvider::TypeSafe => self.typesafe = model,
            DecisionProvider::OpenAi => self.openai = model,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub bind_addr: String,
    pub webhook_signing_secrets: Vec<String>,
    pub max_timestamp_skew_secs: i64,
    pub custom_auth_headers: HashMap<String, String>,
    pub dedup_ttl_secs: u64,
    pub litellm_base_url: String,
    pub litellm_api_key: String,
    pub decision_provider: DecisionProvider,
    pub decision_models: DecisionModels,
    pub decision_fallback_providers: Vec<DecisionProvider>,
    pub typesafe_long_context: bool,
    pub llm_escalation_enabled: bool,
    pub llm_judge_model: String,
    pub llm_reasoning_effort: Option<String>,
    pub llm_max_tokens: u32,
    pub llm_failure_fallback: LlmFailureFallback,
    pub llm_fallback_deny_threshold: f64,
    pub log_decision_scores: bool,
    pub log_level: String,
    pub log_format: LogFormat,
    pub console_log_format: Option<LogFormat>,
    pub log_frame_content: LogFrameContent,
    pub log_frame_max_chars: usize,
    pub log_file: Option<String>,
    pub startup_banner: StartupBannerMode,
    pub startup_preflight: bool,
    pub startup_preflight_timeout_ms: u64,
    pub connect_timeout_ms: u64,
    pub decision_max_retries: usize,
    pub total_deadline_ms: u64,
    pub decision_timeout_ms: u64,
    pub llm_timeout_ms: u64,
    pub failure_mode: FailureMode,
    pub enable_static_patterns: bool,
    pub policy_config_path: Option<String>,
    pub policy_reload_interval_secs: u64,
    pub max_eval_chars_override: Option<usize>,
    pub skip_tool_results_override: Option<bool>,
    pub policy: PolicyConfig,
    pub compiled_policy: CompiledPolicy,
}

impl AppConfig {
    pub fn from_env_and_file() -> Result<Self, ConfigError> {
        let policy_path =
            env_opt("POLICY_CONFIG_PATH").unwrap_or_else(|| "config/policies.toml".to_string());
        let (mut policy, policy_config_path) = if Path::new(&policy_path).exists() {
            let content = fs::read_to_string(&policy_path).map_err(|source| ConfigError::Io {
                path: policy_path.clone(),
                source,
            })?;
            (toml::from_str::<PolicyConfig>(&content)?, Some(policy_path))
        } else {
            (PolicyConfig::default(), None)
        };
        let max_eval_chars_override = match env_opt("MAX_EVAL_CHARS") {
            Some(v) => Some(v.parse::<usize>().map_err(|e| ConfigError::Invalid {
                field: "MAX_EVAL_CHARS".to_string(),
                reason: e.to_string(),
            })?),
            None => None,
        };
        let skip_tool_results_override = match env_opt("SKIP_TOOL_RESULTS_ON_PROMPT") {
            Some(v) => Some(match v.to_ascii_lowercase().as_str() {
                "true" | "1" | "yes" => true,
                "false" | "0" | "no" => false,
                _ => {
                    return Err(ConfigError::Invalid {
                        field: "SKIP_TOOL_RESULTS_ON_PROMPT".to_string(),
                        reason: format!("invalid boolean '{v}'"),
                    });
                }
            }),
            None => None,
        };
        policy.apply_env_overrides(max_eval_chars_override, skip_tool_results_override);

        let primary_secret = env_required("WEBHOOK_SIGNING_SECRET")?;
        let mut webhook_signing_secrets = vec![primary_secret];
        if let Some(prev) = env_opt("WEBHOOK_SIGNING_SECRETS_PREVIOUS") {
            for item in prev.split(',') {
                let trimmed = item.trim();
                if !trimmed.is_empty() {
                    webhook_signing_secrets.push(trimmed.to_string());
                }
            }
        }

        let mut custom_auth_headers = HashMap::new();
        if let (Some(name), Some(value)) = (
            env_opt("CUSTOM_AUTH_HEADER_NAME"),
            env_opt("CUSTOM_AUTH_HEADER_VALUE"),
        ) {
            custom_auth_headers.insert(name.to_ascii_lowercase(), value);
        }

        let decision_provider = match env_opt("DECISION_PROVIDER") {
            Some(v) => DecisionProvider::parse(&v)?,
            None => DecisionProvider::TypeSafe,
        };

        let mut decision_models = DecisionModels {
            google: env_opt("DECISION_MODEL_GOOGLE")
                .unwrap_or_else(|| "gemini/gemini-decision-1".to_string()),
            typesafe: env_opt("DECISION_MODEL_TYPESAFE")
                .unwrap_or_else(|| "typesafe/jev-latest".to_string()),
            openai: env_opt("DECISION_MODEL_OPENAI")
                .unwrap_or_else(|| "openai/gpt-6-luna".to_string()),
        };
        if let Some(override_model) = env_opt("DECISION_MODEL") {
            decision_models.set_model_for(decision_provider, override_model);
        }

        let mut decision_fallback_providers = Vec::new();
        if let Some(raw_fallbacks) = env_opt("DECISION_FALLBACK_PROVIDERS") {
            for item in raw_fallbacks.split(',') {
                let trimmed = item.trim();
                if !trimmed.is_empty() {
                    decision_fallback_providers.push(DecisionProvider::parse(trimmed)?);
                }
            }
        }

        let failure_mode = match env_opt("FAILURE_MODE") {
            Some(v) => FailureMode::parse(&v)?,
            None => FailureMode::Http503,
        };

        let litellm_base_url = env_opt("LITELLM_BASE_URL")
            .unwrap_or_else(|| "http://127.0.0.1:4000".to_string())
            .trim_end_matches('/')
            .to_string();

        let llm_failure_fallback = match env_opt("LLM_FAILURE_FALLBACK") {
            Some(v) => LlmFailureFallback::parse(&v)?,
            None => LlmFailureFallback::Stage1Score,
        };

        let llm_reasoning_effort = env_opt("LLM_REASONING_EFFORT").map(|v| v.to_ascii_lowercase());
        let log_level = env_opt("LOG_LEVEL")
            .unwrap_or_else(|| "info".to_string())
            .to_ascii_lowercase();
        let log_format = match env_opt("LOG_FORMAT") {
            Some(v) => LogFormat::parse(&v)?,
            None => LogFormat::Json,
        };
        let console_log_format = match env_opt("CONSOLE_LOG_FORMAT") {
            Some(v) => parse_console_log_format(&v)?,
            None => None,
        };
        let log_frame_content = match env_opt("LOG_FRAME_CONTENT") {
            Some(v) => LogFrameContent::parse(&v)?,
            None => LogFrameContent::Off,
        };
        let startup_banner = match env_opt("STARTUP_BANNER") {
            Some(v) => StartupBannerMode::parse(&v)?,
            None => StartupBannerMode::Auto,
        };

        let config = Self {
            bind_addr: env_opt("BIND_ADDR").unwrap_or_else(|| "0.0.0.0:8080".to_string()),
            webhook_signing_secrets,
            max_timestamp_skew_secs: parse_env_i64("WEBHOOK_MAX_SKEW_SECS", 300)?,
            custom_auth_headers,
            dedup_ttl_secs: parse_env_u64("WEBHOOK_DEDUP_TTL_SECS", 60)?,
            litellm_base_url,
            litellm_api_key: env_opt("LITELLM_API_KEY").unwrap_or_default(),
            decision_provider,
            decision_models,
            decision_fallback_providers,
            typesafe_long_context: parse_env_bool("TYPESAFE_LONG_CONTEXT", true)?,
            llm_escalation_enabled: parse_env_bool("LLM_ESCALATION_ENABLED", true)?,
            llm_judge_model: env_opt("LLM_JUDGE_MODEL")
                .unwrap_or_else(|| "gpt-4.1-mini".to_string()),
            llm_reasoning_effort,
            llm_max_tokens: parse_env_u32("LLM_MAX_TOKENS", 256)?,
            llm_failure_fallback,
            llm_fallback_deny_threshold: parse_env_f64("LLM_FALLBACK_DENY_THRESHOLD", 0.50)?,
            log_decision_scores: parse_env_bool("LOG_DECISION_SCORES", true)?,
            log_level,
            log_format,
            console_log_format,
            log_frame_content,
            log_frame_max_chars: parse_env_usize("LOG_FRAME_MAX_CHARS", 4000)?,
            log_file: env_opt("LOG_FILE"),
            startup_banner,
            startup_preflight: parse_env_bool("STARTUP_PREFLIGHT", true)?,
            startup_preflight_timeout_ms: parse_env_u64("STARTUP_PREFLIGHT_TIMEOUT_MS", 3500)?,
            connect_timeout_ms: parse_env_u64("LITELLM_CONNECT_TIMEOUT_MS", 2500)?,
            decision_max_retries: parse_env_usize("DECISION_MAX_RETRIES", 1)?,
            total_deadline_ms: parse_env_u64("TOTAL_DEADLINE_MS", 4600)?,
            decision_timeout_ms: parse_env_u64("DECISION_TIMEOUT_MS", 3000)?,
            llm_timeout_ms: parse_env_u64("LLM_TIMEOUT_MS", 2500)?,
            failure_mode,
            enable_static_patterns: parse_env_bool("ENABLE_STATIC_PATTERNS", true)?,
            policy_config_path,
            policy_reload_interval_secs: parse_env_u64("POLICY_RELOAD_INTERVAL_SECS", 2)?,
            max_eval_chars_override,
            skip_tool_results_override,
            policy,
            compiled_policy: CompiledPolicy::default(),
        };

        config.validate_and_compile()
    }

    pub fn validate_and_compile(mut self) -> Result<Self, ConfigError> {
        if self.webhook_signing_secrets.is_empty() {
            return Err(ConfigError::Invalid {
                field: "webhook_signing_secrets".to_string(),
                reason: "at least one signing secret is required".to_string(),
            });
        }
        for (idx, secret) in self.webhook_signing_secrets.iter().enumerate() {
            decode_whsec_secret(secret).map_err(|reason| ConfigError::Invalid {
                field: format!("webhook_signing_secrets[{idx}]"),
                reason,
            })?;
        }

        if self.max_timestamp_skew_secs < 0 {
            return Err(ConfigError::Invalid {
                field: "max_timestamp_skew_secs".to_string(),
                reason: "must be non-negative".to_string(),
            });
        }

        self.litellm_base_url = self.litellm_base_url.trim_end_matches('/').to_string();
        if self.litellm_base_url.is_empty() {
            return Err(ConfigError::Invalid {
                field: "litellm_base_url".to_string(),
                reason: "must not be empty".to_string(),
            });
        }

        if let Some(ref effort) = self.llm_reasoning_effort
            && !matches!(
                effort.as_str(),
                "none" | "disable" | "minimal" | "low" | "medium" | "high" | "xhigh"
            )
        {
            return Err(ConfigError::Invalid {
                field: "llm_reasoning_effort".to_string(),
                reason: format!(
                    "unsupported effort '{effort}', expected none|disable|minimal|low|medium|high|xhigh"
                ),
            });
        }

        if self.llm_max_tokens == 0 {
            return Err(ConfigError::Invalid {
                field: "llm_max_tokens".to_string(),
                reason: "must be greater than 0".to_string(),
            });
        }

        if !(0.0..=1.0).contains(&self.llm_fallback_deny_threshold) {
            return Err(ConfigError::Invalid {
                field: "llm_fallback_deny_threshold".to_string(),
                reason: "must be between 0.0 and 1.0".to_string(),
            });
        }

        self.log_level = self.log_level.trim().to_ascii_lowercase();
        if !matches!(
            self.log_level.as_str(),
            "trace" | "debug" | "info" | "warn" | "error"
        ) {
            return Err(ConfigError::Invalid {
                field: "log_level".to_string(),
                reason: format!(
                    "unsupported log_level '{}', expected trace|debug|info|warn|error",
                    self.log_level
                ),
            });
        }

        self.custom_auth_headers = self
            .custom_auth_headers
            .into_iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v))
            .collect();

        self.compiled_policy = CompiledPolicy::compile(self.policy.clone())?;

        Ok(self)
    }
}

pub fn decode_whsec_secret(secret: &str) -> Result<Vec<u8>, String> {
    let trimmed = secret.trim();
    let encoded = trimmed.strip_prefix("whsec_").unwrap_or(trimmed);
    if encoded.is_empty() {
        return Err("signing secret payload is empty".to_string());
    }
    STANDARD
        .decode(encoded)
        .or_else(|_| STANDARD_NO_PAD.decode(encoded.trim_end_matches('=')))
        .map_err(|e| format!("invalid base64 signing secret: {e}"))
}

fn env_opt(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn env_required(name: &'static str) -> Result<String, ConfigError> {
    env_opt(name).ok_or(ConfigError::MissingEnv(name))
}

fn parse_env_usize(name: &str, default: usize) -> Result<usize, ConfigError> {
    match env_opt(name) {
        Some(v) => v.parse::<usize>().map_err(|e| ConfigError::Invalid {
            field: name.to_string(),
            reason: e.to_string(),
        }),
        None => Ok(default),
    }
}

fn parse_env_u64(name: &str, default: u64) -> Result<u64, ConfigError> {
    match env_opt(name) {
        Some(v) => v.parse::<u64>().map_err(|e| ConfigError::Invalid {
            field: name.to_string(),
            reason: e.to_string(),
        }),
        None => Ok(default),
    }
}

fn parse_env_u32(name: &str, default: u32) -> Result<u32, ConfigError> {
    match env_opt(name) {
        Some(v) => v.parse::<u32>().map_err(|e| ConfigError::Invalid {
            field: name.to_string(),
            reason: e.to_string(),
        }),
        None => Ok(default),
    }
}

fn parse_env_f64(name: &str, default: f64) -> Result<f64, ConfigError> {
    match env_opt(name) {
        Some(v) => v.parse::<f64>().map_err(|e| ConfigError::Invalid {
            field: name.to_string(),
            reason: e.to_string(),
        }),
        None => Ok(default),
    }
}

fn parse_env_i64(name: &str, default: i64) -> Result<i64, ConfigError> {
    match env_opt(name) {
        Some(v) => v.parse::<i64>().map_err(|e| ConfigError::Invalid {
            field: name.to_string(),
            reason: e.to_string(),
        }),
        None => Ok(default),
    }
}

fn parse_env_bool(name: &str, default: bool) -> Result<bool, ConfigError> {
    match env_opt(name) {
        Some(v) => match v.to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Ok(true),
            "false" | "0" | "no" => Ok(false),
            _ => Err(ConfigError::Invalid {
                field: name.to_string(),
                reason: format!("invalid boolean '{v}'"),
            }),
        },
        None => Ok(default),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_log_format_and_frame_content_modes() {
        assert_eq!(LogFormat::parse("JSON").unwrap(), LogFormat::Json);
        assert_eq!(LogFormat::parse("pretty").unwrap(), LogFormat::Pretty);
        assert_eq!(LogFormat::parse("compact").unwrap(), LogFormat::Text);
        assert!(LogFormat::parse("xml").is_err());

        assert_eq!(LogFrameContent::parse("off").unwrap(), LogFrameContent::Off);
        assert_eq!(
            LogFrameContent::parse("denied_only").unwrap(),
            LogFrameContent::DeniedOnly
        );
        assert_eq!(
            LogFrameContent::parse("inspected").unwrap(),
            LogFrameContent::Inspected
        );
        assert_eq!(
            LogFrameContent::parse("prompt").unwrap(),
            LogFrameContent::Inspected
        );
        assert_eq!(LogFrameContent::parse("raw").unwrap(), LogFrameContent::Raw);
        assert!(LogFrameContent::parse("invalid").is_err());

        assert_eq!(parse_console_log_format("auto").unwrap(), None);
        assert_eq!(
            parse_console_log_format("text").unwrap(),
            Some(LogFormat::Text)
        );
        assert!(parse_console_log_format("yaml").is_err());

        assert_eq!(
            StartupBannerMode::parse("auto").unwrap(),
            StartupBannerMode::Auto
        );
        assert_eq!(
            StartupBannerMode::parse("always").unwrap(),
            StartupBannerMode::Always
        );
        assert_eq!(
            StartupBannerMode::parse("true").unwrap(),
            StartupBannerMode::Always
        );
        assert_eq!(
            StartupBannerMode::parse("off").unwrap(),
            StartupBannerMode::Off
        );
        assert!(StartupBannerMode::parse("maybe").is_err());
    }
}
