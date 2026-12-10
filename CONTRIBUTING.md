# Contributing to `grokbot-guard`

Thank you for helping improve `grokbot-guard`!

## Prerequisites

- **Rust 1.85+** (Rust 2024 edition; tested with `rustc 1.97+`)
- Optional: a local or remote [LiteLLM Proxy](https://docs.litellm.ai/docs/decisions) for live end-to-end testing (unit & integration tests use `wiremock` and require no live API keys).

## Development Workflow

```bash
# Format code
cargo fmt

# Run lint checks (CI enforces zero warnings)
cargo clippy --all-targets -- -D warnings

# Run all unit and integration tests
cargo test --all-targets

# Build optimized release binary
cargo build --release
```

To smoke-test a locally running server with signed webhook frames:

```bash
cp .env.example .env
cargo run --example send_test_frame
```

## Guidelines for Contributing Policy Rules (`config/policies.toml`)

1. **Pure Rust `regex` Syntax Only**
   - `regex::Regex` / `RegexSet` guarantee linear-time matching and intentionally do **not** support lookahead/lookbehind (`(?=...)`, `(?!...)`) or backreferences (`\1`).
   - Instead of negative lookaheads, use `allowlist_regexes` (for sample/test tokens like `EXAMPLE` or `4242...`), `validator`, and `context_keywords` (`±context_window_chars`).

2. **Avoid False Positives on Structured IDs**
   - Numeric identifiers (SSNs, credit cards, ABA routing numbers, NPIs, DEAs) must pair `validator = "..."` with `context_keywords` unless the token format is strictly self-identifying (e.g., `ghp_`, `AKIA`, `-----BEGIN ... PRIVATE KEY-----`).
   - Keep `applies_to` and `tool_names` as narrow as appropriate (e.g., shell-command checks belong in `applies_to = ["tool_call"]` with `tool_names = ["Shell"]`).

3. **Default Broad PII / Domain-Specific Rules to `mode = "log_only"`**
   - Broad PII or HIPAA patterns should start in `mode = "log_only"` so operators can validate precision via `log_only_hits` before promoting to `enforce`.

4. **Test with Synthetic Fixtures Only**
   - Never commit real API keys, tokens, customer data, or internal hostnames in `tests/` or `examples/`. Use clearly synthetic values (and check that `cargo test` passes without hitting external endpoints).

## Pull Request Checklist

- [ ] `cargo fmt --all -- --check` passes
- [ ] `cargo clippy --all-targets -- -D warnings` passes with 0 warnings
- [ ] `cargo test --all-targets` passes
- [ ] Documentation in `README.md`, `docs/`, or `.env.example` is updated if behavior or configuration changed
