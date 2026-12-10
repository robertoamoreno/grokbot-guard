use serde::{Deserialize, Deserializer, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FrameType {
    Prompt,
    ToolCall,
    #[serde(other)]
    Unknown,
}

impl FrameType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Prompt => "prompt",
            Self::ToolCall => "tool_call",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct InferenceHookFrame {
    #[serde(rename = "type")]
    pub frame_type: FrameType,
    pub request_id: String,
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub actor: Option<Actor>,
    pub source: FrameSource,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub messages: Vec<FrameMessage>,
    #[serde(default)]
    pub metadata: serde_json::Value,
}

impl InferenceHookFrame {
    pub fn is_config_test(&self) -> bool {
        self.source.application == "config-test"
    }

    pub fn actor_id(&self) -> Option<&str> {
        self.actor.as_ref().and_then(|a| a.id.as_deref())
    }

    pub fn actor_email(&self) -> Option<&str> {
        self.actor.as_ref().and_then(|a| a.email_address.as_deref())
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Actor {
    #[serde(rename = "type", default)]
    pub actor_type: Option<String>,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub email_address: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FrameSource {
    pub application: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FrameMessage {
    pub role: String,
    #[serde(default)]
    pub content: MessageContent,
}

#[derive(Debug, Clone)]
pub enum MessageContent {
    Blocks(Vec<ContentBlock>),
    Text(String),
}

impl Default for MessageContent {
    fn default() -> Self {
        Self::Blocks(Vec::new())
    }
}

impl<'de> Deserialize<'de> for MessageContent {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = serde_json::Value::deserialize(deserializer)?;
        match value {
            serde_json::Value::String(s) => Ok(Self::Text(s)),
            serde_json::Value::Array(items) => {
                let mut blocks = Vec::with_capacity(items.len());
                for item in items {
                    let block: ContentBlock =
                        serde_json::from_value(item).map_err(serde::de::Error::custom)?;
                    blocks.push(block);
                }
                Ok(Self::Blocks(blocks))
            }
            serde_json::Value::Null => Ok(Self::Blocks(Vec::new())),
            _ => Ok(Self::Blocks(Vec::new())),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ToolInfo {
    #[serde(rename = "type", default)]
    pub info_type: Option<String>,
    #[serde(default)]
    pub tool_type: Option<String>,
    #[serde(default)]
    pub toolset_name: Option<String>,
    #[serde(default)]
    pub origin: Option<String>,
    #[serde(default)]
    pub verified_origin: Option<bool>,
}

#[derive(Debug, Clone)]
pub enum ContentBlock {
    Text {
        text: String,
    },
    Attachment {
        file_name: Option<String>,
        media_type: Option<String>,
        size_bytes: Option<u64>,
        text: Option<String>,
    },
    ToolUse {
        id: Option<String>,
        tool_name: Option<String>,
        input: serde_json::Value,
        tool_info: Option<ToolInfo>,
    },
    ToolResult {
        tool_use_id: Option<String>,
        content: serde_json::Value,
        output: Option<serde_json::Value>,
        is_error: Option<bool>,
    },
    Unknown {
        block_type: String,
    },
}

#[derive(Debug, Deserialize)]
struct RawContentBlock {
    #[serde(rename = "type", default)]
    block_type: String,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    file_name: Option<String>,
    #[serde(default)]
    media_type: Option<String>,
    #[serde(default)]
    size_bytes: Option<u64>,
    #[serde(default)]
    id: Option<String>,
    #[serde(default, alias = "name")]
    tool_name: Option<String>,
    #[serde(default)]
    input: Option<serde_json::Value>,
    #[serde(default)]
    tool_info: Option<ToolInfo>,
    #[serde(default)]
    tool_use_id: Option<String>,
    #[serde(default)]
    content: Option<serde_json::Value>,
    #[serde(default)]
    output: Option<serde_json::Value>,
    #[serde(default)]
    is_error: Option<bool>,
}

impl<'de> Deserialize<'de> for ContentBlock {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawContentBlock::deserialize(deserializer)?;
        match raw.block_type.as_str() {
            "text" => Ok(Self::Text {
                text: raw.text.unwrap_or_default(),
            }),
            "attachment" => Ok(Self::Attachment {
                file_name: raw.file_name,
                media_type: raw.media_type,
                size_bytes: raw.size_bytes,
                text: raw.text,
            }),
            "tool_use" => Ok(Self::ToolUse {
                id: raw.id,
                tool_name: raw.tool_name,
                input: raw.input.unwrap_or(serde_json::Value::Null),
                tool_info: raw.tool_info,
            }),
            "tool_result" => Ok(Self::ToolResult {
                tool_use_id: raw.tool_use_id.or(raw.id),
                content: raw.content.unwrap_or(serde_json::Value::Null),
                output: raw.output,
                is_error: raw.is_error,
            }),
            other => Ok(Self::Unknown {
                block_type: other.to_string(),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerdictAction {
    Allow,
    Deny,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerdictResponse {
    pub action: VerdictAction,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deny_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference_id: Option<String>,
}

impl VerdictResponse {
    pub fn allow(reference_id: Option<&str>) -> Self {
        Self {
            action: VerdictAction::Allow,
            deny_reason: None,
            reference_id: reference_id.and_then(sanitize_reference_id),
        }
    }

    pub fn deny(reason: &str, reference_id: Option<&str>) -> Self {
        let truncated_reason: String = reason.trim().chars().take(500).collect();
        let final_reason = if truncated_reason.is_empty() {
            "Blocked by your organization's security policy.".to_string()
        } else {
            truncated_reason
        };
        Self {
            action: VerdictAction::Deny,
            deny_reason: Some(final_reason),
            reference_id: reference_id.and_then(sanitize_reference_id),
        }
    }
}

/// Sanitize reference_id per Grok Bot Inference Hooks spec:
/// up to 50 characters from `[A-Za-z0-9._:/-]`.
pub fn sanitize_reference_id(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '/' | '-') {
                c
            } else {
                '-'
            }
        })
        .take(50)
        .collect();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deserializes_unknown_fields_and_blocks_without_error() {
        let json = r#"{
          "type": "prompt",
          "request_id": "req_123",
          "tenant_id": "team_abc",
          "actor": {"type": "user", "id": "user_1", "email_address": null, "extra_actor_field": true},
          "source": {"application": "grok-bot-next", "extra_source_field": 42},
          "session_id": null,
          "model": null,
          "future_top_level": {"nested": [1, 2, 3]},
          "messages": [
            {
              "role": "user",
              "content": [
                {"type": "text", "text": "hello"},
                {"type": "future_cursor_block", "data": 123, "flag": true}
              ]
            }
          ],
          "metadata": {}
        }"#;

        let frame: InferenceHookFrame = serde_json::from_str(json).expect("must parse");
        assert_eq!(frame.frame_type, FrameType::Prompt);
        assert_eq!(frame.request_id, "req_123");
        match &frame.messages[0].content {
            MessageContent::Blocks(blocks) => {
                assert_eq!(blocks.len(), 2);
                assert!(matches!(blocks[1], ContentBlock::Unknown { .. }));
            }
            _ => panic!("expected blocks"),
        }
    }

    #[test]
    fn sanitizes_reference_id_and_truncates_deny_reason() {
        let long_reason = "x".repeat(650);
        let verdict = VerdictResponse::deny(
            &long_reason,
            Some("policy id with spaces & symbols! 12345678901234567890"),
        );
        assert_eq!(verdict.deny_reason.as_ref().unwrap().chars().count(), 500);
        let ref_id = verdict.reference_id.unwrap();
        assert!(ref_id.len() <= 50);
        assert!(
            ref_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '/' | '-'))
        );
    }
}
