# Security Policy

## Architectural Security Controls

`grokbot-guard` is designed to inspect untrusted user prompts and AI agent tool-call frames safely under strict latency budgets:

1. **Webhook Authentication & Replay Protection**
   - Verifies [Standard Webhooks](https://www.standardwebhooks.com/) `webhook-signature` (`v1,<base64>` HMAC-SHA256) over the **exact raw request body bytes** before JSON deserialization.
   - Enforces a replay timestamp window via `WEBHOOK_MAX_SKEW_SECS` (default: `300s`).
   - Supports zero-downtime key rotation via `WEBHOOK_SIGNING_SECRETS_PREVIOUS` (comma-separated old `whsec_...` keys).
   - Verifies optional custom HTTP headers (`CUSTOM_AUTH_HEADER_NAME` / `CUSTOM_AUTH_HEADER_VALUE`) and signatures using constant-time equality (`subtle::ConstantTimeEq`).
   - Rejects requests where the signed `webhook-id` header disagrees with `frame.request_id`.

2. **Linear-Time Pattern Engine (ReDoS Resistance)**
   - Tier 0 static checks use Rust's `regex::RegexSet` and `regex::Regex` finite-automaton engine, guaranteeing linear-time `O(n)` scanning without catastrophic backtracking.

3. **Privacy-by-Default Telemetry**
   - `LOG_FRAME_CONTENT` defaults to `off`, logging only opaque identifiers (`request_id`, `tenant_id`, `actor_id`, `session_id`), latency, and numeric rule probabilities (`LOG_DECISION_SCORES=true`).
   - Never keep `LOG_FRAME_CONTENT=inspected` or `raw` in production logs unless your log sink has strict PII/PHI retention and access controls.

4. **Container Isolation**
   - The provided [`Dockerfile`](Dockerfile) builds a minimal runtime image running as an unprivileged system user (`appuser`, UID `10001`).

5. **LiteLLM Guardrail Warning (`MASK` / `hide-secrets` Redaction Trap)**
   - Grok Bot Inference Hooks can only return `allow` or `deny` — the webhook cannot rewrite the prompt sent to Grok Bot's model.
   - **Do not** attach redacting/masking LiteLLM guardrails (such as `hide-secrets` or Presidio `MASK` mode) to the LiteLLM virtual key used by `grokbot-guard` for `/v1/decisions`. If LiteLLM replaces a secret with `[REDACTED]` before `/v1/decisions` evaluates the payload, the Decision model will observe `[REDACTED]` and return `allow`, allowing the unredacted secret to proceed in Grok Bot.
   - Use local `[[static_patterns]]` or `[[decision_rules]]` in [`config/policies.toml`](config/policies.toml) to return an explicit `deny` verdict instead.

## Reporting a Vulnerability

If you discover a security vulnerability in `grokbot-guard` (authentication bypass, regex bypass, SSRF/memory bug, or secret handling flaw):

- **Do not open a public GitHub issue** with exploit details.
- Report the issue privately via GitHub Security Advisories (**Security → Advisories → Report a vulnerability**) on the repository, or contact the maintainers directly with:
  - A description of the vulnerability and affected files/versions.
  - Minimal reproduction steps or a failing test fixture (using synthetic/dummy tokens only).
  - Potential impact and any suggested remediation.

We aim to acknowledge reports within 48 hours and coordinate a fix before public disclosure.
