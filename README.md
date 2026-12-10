# `grokbot-guard`

[![CI](https://github.com/robertoamoreno/grokbot-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/robertoamoreno/grokbot-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust 2024](https://img.shields.io/badge/Rust-2024%20Edition-orange.svg)](Cargo.toml)

A fast, deadline-aware Rust policy, secret-scanning, DLP, and HIPAA guard server implementing the **Grok Bot Inference Hooks** webhook protocol, backed by **LiteLLM**.

`grokbot-guard` evaluates incoming `prompt` and `tool_call` webhook frames within Cursor's **5,000 ms** Verdict Timeout budget using a three-tier pipeline:

1. **Tier 0 (`< 0.1 ms`) — Local `RegexSet` + Mathematical Validators:** Single-pass deterministic scanning for leaked API keys, private keys, database credentials, agent `Shell`/`Read` exfiltration commands, PCI/PII checksums, and HIPAA identifiers.
2. **Tier 1 (`~250–450 ms`) — LiteLLM Decision API (`POST /v1/decisions`):** Semantic classification via **OpenAI** (`gpt-6-luna`), **TypeSafe** (`typesafe/jev-latest`), or **Google** (`gemini/gemini-decision-1`) with automatic retries and provider fallbacks.
3. **Tier 2 (`~650–1,000 ms`, Gray-Zone Only) — Generative LLM Judge (`POST /v1/chat/completions`):** Secondary review triggered only when Stage 1 scores land between `low_threshold` and `high_threshold` (or on `refusal`), with graceful fallback to Stage 1 calibrated scores if Stage 2 times out.

---

## Official Upstream Documentation

- **[Grok Bot Inference Hooks](https://docs.grok.com/grok-bot/inference-hooks)** — Webhook contract, `prompt` / `tool_call` frame schemas, `5,000 ms` timeout, Shadow/Allow/Block modes, and circuit breaker
- **[Grok Bot Security](https://docs.grok.com/grok-bot/security)** — Enterprise security model and data handling for Grok Bot
- **[Grok Bot for Teams and Enterprises](https://docs.grok.com/grok-bot/teams-and-enterprises)** — Organization rollout and administration
- **[LiteLLM `/v1/decisions` & `/v1/systemone`](https://docs.litellm.ai/docs/decisions)** — Unified Decision API specification for OpenAI, TypeSafe, and Google decision models
- **[Standard Webhooks](https://www.standardwebhooks.com/)** — `whsec_` HMAC-SHA256 signature and zero-downtime key rotation specification

---

## How It Works

```mermaid
flowchart TD
    Bot["Grok Bot (prompt / tool_call)"] -->|"POST /v1/hooks/grokbot"| Verify["Standard Webhooks Auth + Custom Header"]
    Verify --> Cache{"webhook-id retry cache"}
    Cache -->|hit| CachedResp["Return cached HTTP 200 verdict"]
    Cache -->|miss| Extract["Extract Payload (active_turn / strip GetDynamicTools)"]
    Extract --> Tier0{"Tier 0: RegexSet + Checksums + Context"}
    Tier0 -->|enforced match| Deny0["HTTP 200 deny (static:rule_id)"]
    Tier0 -->|clean or log_only| Tier1["Tier 1: LiteLLM POST /v1/decisions"]
    Tier1 -->|prob < low_threshold| Allow1["HTTP 200 allow"]
    Tier1 -->|prob >= high_threshold| Deny1["HTTP 200 deny (dec:provider:rule_id)"]
    Tier1 -->|gray zone or refusal| Tier2["Tier 2: LiteLLM POST /v1/chat/completions"]
    Tier2 --> Verdict2["HTTP 200 allow or deny (llm:policy_id)"]
    Tier1 -->|upstream error| Fail503["HTTP 503 (or fail-open allow)"]
```

- **No Sticky Conversation Locks:** Uses `inspection_scope = "active_turn"` by default so a blocked message in conversation history does not permanently lock subsequent clean turns.
- **Monitor-Bot Friendly:** With `skip_tool_results = true` (default in [`config/policies.toml`](config/policies.toml)), inbound `tool_result` data on `prompt` frames is skipped so bots monitoring Slack channels or CRM tickets are not blocked by pasted external strings, while outbound `tool_call` frames are still checked before execution.
- **Hot-Reloadable Rules:** Edits to [`config/policies.toml`](config/policies.toml) reload automatically every `POLICY_RELOAD_INTERVAL_SECS` (`2s`) with zero downtime; invalid TOML/regex edits keep the previous valid policy active.

---

## Built-In Policy Packs ([`config/policies.toml`](config/policies.toml))

| Pack | Default Mode | Coverage |
| :--- | :--- | :--- |
| **Secrets & Cryptographic Keys** | `enforce` | PEM (`RSA`, `EC`, `OPENSSH`, `DSA`, `PGP`) & PuTTY private keys; AWS Access Keys (`AKIA`/`ASIA`); GCP API keys & service-account JSON; GitHub PATs; Slack tokens & webhooks; HubSpot (`pat-na1-...`); Stripe live keys; SendGrid; OpenAI (`sk-proj-...`); Anthropic (`sk-ant-api03-...`); Hugging Face; DB URIs with embedded passwords (with `EXAMPLE`/test allowlists) |
| **Agent `tool_call` Guards** | `enforce` | Scoped via `tool_names = ["Shell", "Read"]` — blocks access to `~/.ssh/id_*`, `~/.aws/credentials`, `~/.kube/config`, `/etc/shadow`, cloud IMDS SSRF (`169.254.169.254`), `env \| curl` exfiltration, and `curl \| sh` / `/dev/tcp/` remote execution |
| **Structured PII & Financial (PCI)** | `log_only` | US SSNs (`us_ssn` structural checks), Payment Cards (`luhn` checksum + test card allowlists), US ABA Routing (`us_aba_routing` 3-7-1 checksum), IBAN (`iban` ISO Mod-97 checksum) — all gated by context proximity keywords |
| **HIPAA / Healthcare PHI** | `log_only` | Medicare Beneficiary ID (`hipaa_medicare_mbi`), DEA numbers (`us_dea` checksum), NPI (`us_npi` `80840` + Luhn), HL7 v2 headers (`MSH\|\^~\&\|`), FHIR clinical resources, plus Stage 1 semantic `hipaa_phi_exposure` |
| **Semantic Decision Rules** | `enforce` | `secret_exposure`, `pii_exposure` (`prompt`), and `tool_secret_pii_exfiltration` (`tool_call`) |

See [`docs/POLICIES.md`](docs/POLICIES.md) for the complete schema reference, checksum math, and `log_only` → `enforce` rollout playbook.

---

## Quick Start

### 1. Start LiteLLM Proxy

Configure [`litellm/config.example.yaml`](litellm/config.example.yaml) with your provider API keys (`OPENAI_API_KEY`, `TYPESAFE_API_KEY`, `GEMINI_API_KEY`) and launch LiteLLM:

```bash
litellm --config litellm/config.example.yaml --port 4000
```

> **Note:** Do **not** enable secret-masking/redaction guardrails (such as LiteLLM `hide-secrets` or Presidio `MASK`) on the LiteLLM API key used by `grokbot-guard`. See [`SECURITY.md`](SECURITY.md) for details.

### 2. Configure & Run `grokbot-guard` Locally

```bash
cp .env.example .env
# Edit .env and set WEBHOOK_SIGNING_SECRET, LITELLM_BASE_URL, and LITELLM_API_KEY

cargo run --release
```

Smoke-test with signed mock Grok Bot frames in a second terminal:

```bash
cargo run --example send_test_frame
```

**HTTP Endpoints:**
- `POST /v1/hooks/grokbot` (alias `POST /webhook`) — Grok Bot inference hook endpoint
- `GET /healthz` — Liveness probe (`200 {"status":"ok"}`)
- `GET /readyz` — Readiness probe showing active `decision_provider` and `failure_mode`

### 3. Run with Docker

```bash
docker build -t grokbot-guard .
docker run --rm -p 8080:8080 \
  --env-file .env \
  -v "$(pwd)/config/policies.toml:/app/config/policies.toml:ro" \
  grokbot-guard
```

### 4. Expose Over HTTPS (Port 443)

Grok Bot requires a public `https://` endpoint on **port 443** with a valid public CA certificate (it rejects private IPs, custom ports, and HTTP redirects). For local/edge setups via Cloudflare Tunnel, copy [`cloudflared.example.yml`](cloudflared.example.yml) to `cloudflared.yml` (gitignored) with a single-level subdomain on your zone and run:

```bash
cloudflared tunnel --config cloudflared.yml run
```

---

## Grok Bot Dashboard Setup

1. Open **Dashboard → Grok Bot → Inference Hooks**.
2. Set the Webhook URL to `https://<your-domain>/v1/hooks/grokbot` (and optionally set `CUSTOM_AUTH_HEADER_NAME` / `CUSTOM_AUTH_HEADER_VALUE` to match).
3. Save and copy the `whsec_...` signing secret into `WEBHOOK_SIGNING_SECRET` in `.env`. During secret rotation, put the old secret into `WEBHOOK_SIGNING_SECRETS_PREVIOUS` for at least 1 minute.
4. Click **Test Connection** (`source.application == "config-test"` automatically returns `200 {"action":"allow"}` without hitting LiteLLM).
5. Start in **Shadow Mode** (with **Validate Tool Calls** enabled if desired), monitor logs and `log_only_hits`, then switch Failure Handling to **Allow the Request** or **Block the Request** once latency and false-positive rates look clean.

---

## Observability & Logging

By default (`LOG_FORMAT=json`, `LOG_FRAME_CONTENT=off`), logs contain **only opaque identifiers, scores, and timings** — never raw prompts:

```json
{
  "timestamp": "2026-12-09T19:10:10.918Z",
  "level": "INFO",
  "fields": {
    "message": "inference hook evaluated",
    "request_id": "req_69317bc7-...",
    "tenant_id": "team_...",
    "actor_id": "user_...",
    "session_id": "4346cdec-...",
    "source_app": "grok-bot",
    "frame_type": "tool_call",
    "model": "sand-automation",
    "stage": "decision_api",
    "provider": "openai",
    "action": "allow",
    "reference_id": "dec:openai:allow",
    "max_prob": 0.0,
    "rule_scores": "secret_exposure=0.000,hipaa_phi_exposure=0.000(log_only)",
    "log_only_hits": "-",
    "latency_ms": 291,
    "dedup_hit": false
  }
}
```

- Set `LOG_FILE=logs/inferencehook.log` to tee logs to disk alongside stdout.
- Set `LOG_FRAME_CONTENT=denied_only` during Shadow Mode audits to capture `frame_content` only when a frame is denied or triggers a `log_only` rule (`log_only_hits`).

---

## Key Environment Variables

See [`.env.example`](.env.example) for full documentation. Common knobs:

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `BIND_ADDR` | `0.0.0.0:8080` | HTTP server bind address |
| `WEBHOOK_SIGNING_SECRET` | **required** | Primary `whsec_...` Standard Webhooks signing secret |
| `WEBHOOK_SIGNING_SECRETS_PREVIOUS` | unset | Comma-separated previous secrets accepted during rotation |
| `LITELLM_BASE_URL` / `LITELLM_API_KEY` | `http://127.0.0.1:4000` | LiteLLM gateway URL and bearer key |
| `DECISION_PROVIDER` | `typesafe` (`.env`: `openai`) | Primary Stage 1 provider (`openai`, `typesafe`, `google`) |
| `DECISION_FALLBACK_PROVIDERS` | unset | Comma-separated fallback providers (e.g., `typesafe,google`) |
| `LLM_ESCALATION_ENABLED` | `true` | Enable/disable Stage 2 gray-zone review |
| `LLM_JUDGE_MODEL` | `gpt-4.1-mini` (`.env`: `claude-haiku-5-5`) | Stage 2 chat model for gray-zone scores |
| `LLM_REASONING_EFFORT` | unset (`.env`: `none`) | Reasoning effort (`none`, `minimal`, `low`, ...) for hybrid thinking models |
| `LLM_FAILURE_FALLBACK` | `stage1_score` | On Stage 2 failure: decide via Stage 1 threshold (`stage1_score`) or propagate `FAILURE_MODE` |
| `LLM_FALLBACK_DENY_THRESHOLD` | `0.50` | Stage 1 cutoff when `LLM_FAILURE_FALLBACK=stage1_score` |
| `ENABLE_STATIC_PATTERNS` | `true` | Toggle Tier 0 local `[[static_patterns]]` checks |
| `POLICY_CONFIG_PATH` | `config/policies.toml` | Path to policy rules file |
| `POLICY_RELOAD_INTERVAL_SECS` | `2` | Hot-reload polling interval (`0` = disabled) |
| `SKIP_TOOL_RESULTS_ON_PROMPT` | `false` (`true` in `policies.toml`/`.env`) | Skip inbound `tool_result` blocks on `prompt` frames |
| `MAX_EVAL_CHARS` | `24000` | Head+tail cap on extracted text sent to LiteLLM |
| `TOTAL_DEADLINE_MS` / `DECISION_TIMEOUT_MS` / `LLM_TIMEOUT_MS` | `4600` / `3000` / `2500` | Latency budgets inside Cursor's `5,000 ms` timeout |
| `FAILURE_MODE` | `http_503` | Stage 1 outage behavior (`http_503` or `fail_open_allow`) |
| `LOG_LEVEL` / `LOG_FORMAT` / `LOG_FILE` | `info` / `json` / unset | Log verbosity, formatting (`json`, `pretty`, `text`), and optional file output |
| `CONSOLE_LOG_FORMAT` | `auto` | Stdout format (`auto` = `text` on interactive TTYs, `LOG_FORMAT` otherwise; `LOG_FILE` always uses `LOG_FORMAT`) |
| `STARTUP_BANNER` / `STARTUP_PREFLIGHT` | `auto` / `true` | Render startup status banner on TTY and probe LiteLLM Gateway + Stage 1/2 models on boot (`STARTUP_PREFLIGHT_TIMEOUT_MS=3500`) |
| `LOG_FRAME_CONTENT` / `LOG_DECISION_SCORES` | `off` / `true` | Prompt logging (`off`, `denied_only`, `inspected`, `raw`) & score telemetry |

---

## Further Reading

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — Deep dive into request flow, `active_turn` slicing, provider shaping, `503` vs circuit-breaker behavior, and hot-reload
- [`docs/POLICIES.md`](docs/POLICIES.md) — Policy TOML schema, checksum validator math, `tool_names` scoping, and `log_only` rollout workflow
- [`SECURITY.md`](SECURITY.md) — Security architecture, privacy defaults, LiteLLM masking warning, and vulnerability reporting
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — Dev setup, CI checks, and pattern authoring guidelines

---

*Independent open-source project; not affiliated with or endorsed by xAI, Cursor, or BerriAI / LiteLLM. Licensed under the [MIT License](LICENSE).*
