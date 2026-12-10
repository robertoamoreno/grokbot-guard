# Architecture & Design

`grokbot-guard` implements the [Grok Bot Inference Hooks](https://docs.grok.com/grok-bot/inference-hooks) webhook contract in Rust using a defense-in-depth, deadline-bounded pipeline backed by [LiteLLM](https://docs.litellm.ai/docs/decisions).

## Request Lifecycle & Time Budgets

Grok Bot enforces a default **5,000 ms** Verdict Timeout end-to-end (DNS + TLS + webhook round-trip + evaluation). `grokbot-guard` budgets **4,600 ms** (`TOTAL_DEADLINE_MS`) internally so TLS and network transit stay comfortably inside Cursor's deadline.

```mermaid
flowchart TD
    Req["POST /v1/hooks/grokbot (up to 64 MiB JSON)"] --> Auth["1. Webhook Auth (HMAC-SHA256 whsec_ + custom header)"]
    Auth -->|invalid| U401["HTTP 401 Unauthorized"]
    Auth -->|valid| Dedup{"2. webhook-id in moka cache?"}
    Dedup -->|hit| Cached["HTTP 200 Cached Verdict"]
    Dedup -->|miss| Parse["3. Parse Frame & Verify request_id == webhook-id"]
    Parse -->|config-test| AllowProbe["HTTP 200 allow (0 ms)"]
    Parse -->|grok-bot frame| Extract["4. Payload Extraction (active_turn / GetDynamicTools / skip_tool_results)"]
    Extract -->|empty after filter| AllowEmpty["HTTP 200 allow (0 ms)"]
    Extract --> Tier0{"5. Tier 0: RegexSet + Checksums + Context (< 0.1 ms)"}
    Tier0 -->|enforced match| DenyStatic["HTTP 200 deny (static:<rule_id>)"]
    Tier0 -->|no enforced hit / log_only hits| Tier1["6. Tier 1: LiteLLM POST /v1/decisions"]
    Tier1 -->|upstream error after retries/fallbacks| FailMode{"FAILURE_MODE"}
    FailMode -->|http_503| H503["HTTP 503 Service Unavailable"]
    FailMode -->|fail_open_allow| AllowOpen["HTTP 200 allow (fail-open)"]
    Tier1 -->|all enforced rules < low_threshold| AllowDec["HTTP 200 allow"]
    Tier1 -->|any enforced rule >= high_threshold| DenyDec["HTTP 200 deny (dec:<provider>:<rule_id>)"]
    Tier1 -->|enforced rule in gray zone or refusal| Tier2["7. Tier 2: LiteLLM POST /v1/chat/completions"]
    Tier2 -->|judge JSON verdict| VerdictLLM["HTTP 200 allow or deny (llm:<policy>)"]
    Tier2 -->|timeout or error| Fallback{"LLM_FAILURE_FALLBACK"}
    Fallback -->|stage1_score| ScoreFB["Compare Stage 1 prob vs LLM_FALLBACK_DENY_THRESHOLD"]
    Fallback -->|failure_mode| FailMode
```

---

## 1. Webhook Verification & Retry Deduplication ([`src/webhook.rs`](../src/webhook.rs), [`src/routes.rs`](../src/routes.rs))

- **Raw-Body HMAC Verification:** Cursor signs every request per [Standard Webhooks](https://www.standardwebhooks.com/) using `webhook-id`, `webhook-timestamp`, and `webhook-signature` (`v1,<base64>` HMAC-SHA256 over `<webhook-id>.<webhook-timestamp>.<raw_body>`). Signature verification runs over exact incoming bytes (`axum::body::Bytes`) before JSON parsing.
- **Secret Rotation:** Set `WEBHOOK_SIGNING_SECRETS_PREVIOUS` to a comma-separated list of previous `whsec_...` secrets so key rotation in the dashboard causes zero dropped frames during the ~1-minute transition window.
- **Retry Deduplication:** Cursor retries once on connection errors using the same `webhook-id`. Completed `200` verdicts are cached in an in-memory `moka` cache (`WEBHOOK_DEDUP_TTL_SECS=60`, capacity 10,000), eliminating duplicate LiteLLM calls.
  - `source.application == "config-test"` probes and `503` failures are **never** cached so dashboard **Test Connection** clicks and circuit-breaker **Reset** probes always evaluate live.

---

## 2. Smart Frame Extraction ([`src/extractor.rs`](../src/extractor.rs))

Raw Grok Bot frames contain conversation history, MCP tool schemas, tool results, and attachments. Sending raw transcripts directly to a classifier causes three well-known failure modes addressed in `extract_inspection_payload`:

1. **Preventing Sticky Conversation Locks (`inspection_scope = "active_turn"`):**
   - As noted in the [Inference Hooks FAQ](https://docs.grok.com/grok-bot/inference-hooks), Grok Bot sends prior conversation turns with every new message. Scanning the whole history would permanently block an entire thread after one denied turn.
   - `active_turn` slices from the **trailing user/tool turn** after the last `assistant` message (plus a lightweight `[preceding_assistant_tools]` name/ID summary), keeping historical denials out of scope.
2. **Stripping `GetDynamicTools` Schema Discovery:**
   - Cursor frequently sends `GetDynamicTools` `tool_use` / `tool_result` blocks listing MCP tool schemas. Those schemas are filtered out automatically; turns containing only `GetDynamicTools` resolve as `empty_frame` in `0 ms` with zero LiteLLM cost.
3. **Protecting Read-Only Monitor Bots (`skip_tool_results = true`):**
   - Bots monitoring Slack channels, CRM tickets, or emails receive untrusted external text inside `tool_result` blocks on `prompt` frames. When `skip_tool_results = true`, inbound `tool_result` blocks are skipped during `prompt` checks so pasted tokens in external channels do not crash read-only bots, while **`tool_call` frames still inspect every proposed client/server tool invocation** before it executes.
4. **Tail-Latency Bounding (`max_eval_chars = 24000`):**
   - Oversized attachments or tool payloads are head+tail truncated (`12k` head + `12k` tail with `...[TRUNCATED]...`) so payloads fit inside fast Decision API latency envelopes (~300–500 ms).

---

## 3. Three-Tier Evaluation Pipeline ([`src/policy.rs`](../src/policy.rs))

### Tier 0: Local Static Patterns & Checksums (`< 0.1 ms`)
- All enabled `[[static_patterns]]` regexes compile into a single `regex::RegexSet` DFA (`O(n)` single-pass scan regardless of rule count).
- Any `RegexSet` match goes through four fast deterministic filters before taking action:
  1. **Scope & Actor Exemptions:** `applies_to`, `exclude_actors`, and (for `tool_call` frames) `tool_names` via `extract_filtered_tool_calls`.
  2. **Allowlist:** Optional `allowlist_regexes` (`EXAMPLE`, `4242...` test cards, `localhost`, etc.).
  3. **Mathematical Validator ([`src/validators.rs`](../src/validators.rs)):** Checksum and structural rules (`luhn`, `us_ssn`, `us_aba_routing`, `iban`, `us_npi`, `us_dea`), plus non-digit boundary checks for numeric identifiers.
  4. **Proximity Context (`context_keywords`):** Case-insensitive keyword check within a UTF-8 safe `±context_window_chars` window around the match.
- Matches in `mode = "enforce"` return `HTTP 200 {"action": "deny"}` immediately with `0` LLM calls; matches in `mode = "log_only"` record telemetry in `log_only_hits` and continue to Tier 1.

### Tier 1: LiteLLM Decision API (`POST /v1/decisions`)
- Queries all enabled `[[decision_rules]]` applicable to the frame type and actor in **one batched request** ([`src/litellm/decisions.rs`](../src/litellm/decisions.rs)).
- **Cross-Provider Request Shaping:**
  - `openai` (`gpt-6-luna`): includes `safety_identifier = actor.id`.
  - `typesafe` (`typesafe/jev-latest`): omits `safety_identifier` and optionally sends `TypeSafe-Danger-Zone-Long-Context: true`.
  - `google` (`gemini/gemini-decision-1`): omits provider-specific fields that would error when LiteLLM `drop_params` is false.
- **Retries & Fallbacks:** Retries transient errors (`timeout`, transport error, HTTP `429`, HTTP `5xx`) on the primary provider (`DECISION_MAX_RETRIES=1`) and optionally walks `DECISION_FALLBACK_PROVIDERS` while at least `500 ms` remains in `TOTAL_DEADLINE_MS`.
- **Connection Hygiene ([`src/litellm/mod.rs`](../src/litellm/mod.rs)):** Uses explicit `connect_timeout` (`2500 ms`), `pool_idle_timeout(45s)` (below common 60s NAT/ALB idle drops), and `tcp_keepalive(30s)`.

### Tier 2: Gray-Zone LLM Judge (`POST /v1/chat/completions`)
- Runs **only** when an enforced Stage 1 rule returns a gray-zone score (`low_threshold <= prob < high_threshold`) or a `refusal` ([`src/litellm/chat.rs`](../src/litellm/chat.rs)).
- Wraps untrusted frame text inside `<INSPECTED_FRAME>...</INSPECTED_FRAME>` with strict JSON-mode instructions (`response_format: {"type": "json_object"}`, `temperature: 0.0`).
- **Thinking-Model Token Control (`LLM_REASONING_EFFORT`):** Hybrid models such as `claude-haiku-5-5` may enable adaptive thinking by default and consume completion tokens in `thinking_blocks`. Setting `LLM_REASONING_EFFORT=none` and `LLM_MAX_TOKENS=512` ensures clean, fast JSON output (~800–1000 ms).
- **Stage 2 Degradation (`LLM_FAILURE_FALLBACK=stage1_score`):** If Stage 2 times out or fails after Stage 1 already produced a calibrated probability, `grokbot-guard` compares Stage 1 scores against `LLM_FALLBACK_DENY_THRESHOLD` (`0.50`) instead of returning `503`.

---

## 4. Upstream Failure Semantics (`HTTP 503` vs. `fail_open_allow`)

Per the [Grok Bot Inference Hooks specification](https://docs.grok.com/grok-bot/inference-hooks):
- When `FAILURE_MODE=http_503` (default), Stage 1 outages return **HTTP `503`** so Cursor tracks `Failures per Minute`, respects your dashboard Failure Handling mode (**Allow the Request** vs. **Block the Request**), and engages its circuit breaker cleanly during prolonged upstream outages.
- Setting `FAILURE_MODE=fail_open_allow` forces internal `HTTP 200 {"action":"allow"}` verdicts even if Stage 1 fails.

---

## 5. Hot-Reload & Concurrency

`PolicyEngine` wraps compiled rules in `Arc<RwLock<HotPolicyState>>` containing `Arc<CompiledPolicy>`. Every `POLICY_RELOAD_INTERVAL_SECS` (default `2s`), `maybe_reload_policy` checks the TOML file's mtime asynchronously without holding any lock across `.await` points. Valid edits swap atomically; invalid TOML or regex edits log an `ERROR` and keep the last valid `Arc<CompiledPolicy>` serving traffic with zero downtime.
