# Policy Authoring Guide (`config/policies.toml`)

`grokbot-guard` loads rules from `POLICY_CONFIG_PATH` (default [`config/policies.toml`](../config/policies.toml)) and automatically hot-reloads edits every `POLICY_RELOAD_INTERVAL_SECS` seconds without dropping requests. If an edit fails TOML parsing or regex compilation, the previous valid policy remains active.

---

## Global Inspection Options

```toml
inspection_scope = "active_turn" # "active_turn" (recommended) | "full_transcript"
max_eval_chars = 24000           # Also overridable via MAX_EVAL_CHARS
skip_tool_results = true         # Also overridable via SKIP_TOOL_RESULTS_ON_PROMPT
```

---

## Static Patterns (`[[static_patterns]]`)

Evaluated locally in `< 0.1 ms` via Rust's single-pass `RegexSet`. Set `ENABLE_STATIC_PATTERNS=false` in `.env` to disable Tier 0 without editing `policies.toml`.

### Schema Reference

| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `id` | string | **required** | Unique rule ID (logged in `reference_id` as `static:<id>`). |
| `enabled` | bool | `true` | Toggle a rule off without deleting it (still validated on load). |
| `mode` | string | `"enforce"` | `"enforce"` returns `deny` immediately; `"log_only"` logs hits in `log_only_hits` & `rule_scores` without blocking. |
| `applies_to` | array | **required** | Frame types to inspect: `["prompt"]`, `["tool_call"]`, or both. |
| `regex` | string | **required** | Linear-time Rust [`regex`](https://docs.rs/regex/latest/regex/#syntax) pattern (no lookarounds or backreferences). Prefer TOML single quotes `'...'`. |
| `deny_reason` | string | **required** | User-facing message returned in `deny_reason` (truncated to 500 chars per spec). |
| `validator` | string | none | Optional post-match validator (see table below). |
| `allowlist_regexes` | array | `[]` | Skip any matched substring that matches any allowlist regex. |
| `context_keywords` | array | `[]` | Case-insensitive keywords; at least one must appear within `±context_window_chars` of the match. |
| `context_window_chars` | int | `80` | Character radius on each side of a match when checking `context_keywords`. |
| `tool_names` | array | `[]` | When `applies_to` checks `"tool_call"`, restrict scanning strictly to `tool_use` blocks matching these tool names (case-insensitive, e.g., `["Shell", "Read"]`). |
| `exclude_actors` | array | `[]` | Actor IDs (`user_...`) or email addresses exempt from this rule. |

> **Important:** Rust's `regex` engine forbids lookahead/lookbehind (`(?=...)`, `(?!...)`) and backreferences by design to prevent ReDoS. Use `allowlist_regexes`, `validator`, and `context_keywords` instead.

### Built-In Mathematical & Structural Validators

For numeric PII, PCI, and healthcare IDs, regex alone produces false positives on timestamps, CRM object IDs, and phone numbers. All validators in [`src/validators.rs`](../src/validators.rs) strip formatting (`-`, spaces) before validating:

| `validator` Value | Standard / Algorithm | What It Checks |
| :--- | :--- | :--- |
| `"luhn"` | Payment Card Industry (Luhn Mod-10) | 13–19 ASCII digits, not all identical digits, passes Mod-10 checksum + non-digit boundaries. |
| `"us_ssn"` | SSA Structural Validation | 9 ASCII digits, rejects `000`/`666`/`9xx` areas, `00` group, `0000` serial, repdigits (`111-11-1111`), and well-known sample SSNs (`123-45-6789`, `078-05-1120`). |
| `"us_aba_routing"` | Federal Reserve Routing Checksum | 9 ASCII digits, Fed prefix in `01–12`, `21–32`, `61–72`, `80`, and `(3*(d0+d3+d6) + 7*(d1+d4+d7) + (d2+d5+d8)) % 10 == 0`. |
| `"iban"` | ISO 13616 / ISO 7064 Mod-97 | 15–34 chars starting with `^[A-Z]{2}[0-9]{2}`, rotated Mod-97 remainder equals `1`. |
| `"us_npi"` | HIPAA National Provider Identifier | 10 digits starting with `1` or `2`, validated with ISO health prefix `80840` + Luhn Mod-10 checksum. |
| `"us_dea"` | DEA Prescriber Number | 9 chars (`[ABFMGPR][A-Z9]\d{7}`) where `((d1+d3+d5) + 2*(d2+d4+d6)) % 10 == d7`. |

### Examples

**Self-identifying secret token with example allowlist:**
```toml
[[static_patterns]]
id = "aws_access_key"
mode = "enforce"
applies_to = ["prompt", "tool_call"]
regex = '\b(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b'
allowlist_regexes = ['EXAMPLE$', 'DUMMY', 'TEST']
deny_reason = "AWS Access Key ID detected. Use IAM roles or secret references instead."
```

**Tool-scoped shell guard (won't fire when `Write` creates security docs):**
```toml
[[static_patterns]]
id = "tool_shell_env_exfiltration"
mode = "enforce"
applies_to = ["tool_call"]
tool_names = ["Shell"]
regex = '(?i)\b(?:env|printenv|export\s+-p)\b[^\n]*\|\s*(?:curl|wget|nc|ncat|python|node|perl)\b'
deny_reason = "Shell command blocked: piping environment variables to network tools is prohibited."
```

**HIPAA / PII audit rule with checksum + context proximity:**
```toml
[[static_patterns]]
id = "hipaa_npi"
mode = "log_only"
applies_to = ["prompt", "tool_call"]
regex = '\b[12]\d{9}\b'
validator = "us_npi"
context_keywords = ["npi", "national provider", "provider id", "prescriber", "physician", "clinic"]
context_window_chars = 100
deny_reason = "HIPAA National Provider Identifier (NPI) detected with healthcare context."
```

---

## Decision Rules (`[[decision_rules]]`)

Evaluated semantically via LiteLLM `POST /v1/decisions` ([docs](https://docs.litellm.ai/docs/decisions)).

### Schema Reference

| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `id` | string | **required** | Question identifier (concise `[a-z0-9_]+`). |
| `enabled` | bool | `true` | Toggle rule on/off without removing it. |
| `mode` | string | `"enforce"` | `"enforce"` can block/escalate; `"log_only"` records score and flags `log_only_hits` when `prob >= low_threshold` without blocking or calling Stage 2. |
| `applies_to` | array | **required** | `["prompt"]`, `["tool_call"]`, or both. |
| `question_type` | string | `"predicate"` | `"predicate"` (0.0–1.0 probability), `"choice"`, or `"score"`. |
| `instructions` | string | **required** | Clear positive + negative examples describing what counts vs. routine CRM/work data. |
| `low_threshold` | float | **required** | Scores `< low_threshold` clear immediately (for `log_only`, sets threshold for `log_only_hits`). |
| `high_threshold` | float | **required** | Scores `>= high_threshold` deny immediately (enforced mode). |
| `deny_reason` | string | **required** | Fallback deny explanation returned if Stage 1 denies directly or Stage 2 omits text. |
| `exclude_actors` | array | `[]` | Actor IDs or emails exempt from this rule. |

---

## Safe Rollout Playbook (`log_only` → `enforce`)

1. Start new broad policies (such as **HIPAA PHI** or domain-specific PII) with `mode = "log_only"` in [`config/policies.toml`](../config/policies.toml).
2. Tail `LOG_FILE` (optionally with `LOG_FRAME_CONTENT=denied_only`, which also captures `log_only_hits` frames) and inspect false positives.
3. Refine `instructions`, `low_threshold`/`high_threshold`, or `context_keywords` directly in `config/policies.toml`.
4. Flip `mode = "enforce"` and save — `grokbot-guard` picks up the change within `POLICY_RELOAD_INTERVAL_SECS` (`2s`) with zero downtime.
