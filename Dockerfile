FROM rust:1.97-slim-bookworm AS builder
WORKDIR /app

# Cache dependencies first (lib + bin stub)
COPY Cargo.toml Cargo.lock* ./
RUN mkdir -p src && touch src/lib.rs && echo "fn main() {}" > src/main.rs && cargo build --release && rm -rf src

# Build the actual binary
COPY src ./src
RUN touch src/lib.rs src/main.rs && cargo build --release

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
RUN useradd --system --create-home --uid 10001 appuser

WORKDIR /app
COPY --from=builder /app/target/release/grokbot-guard /usr/local/bin/grokbot-guard
COPY config/policies.toml /app/config/policies.toml

USER appuser
EXPOSE 8080

ENV BIND_ADDR=0.0.0.0:8080
ENV POLICY_CONFIG_PATH=/app/config/policies.toml

ENTRYPOINT ["/usr/local/bin/grokbot-guard"]
