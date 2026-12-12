# Multi-stage build for LightRCS independent Rust RFC 9420 MLS Reference Peer Bot
# Uses mls-rs 0.51.0 + mls-rs-crypto-rustcrypto 0.18.0 (pure Rust, MSRV <= 1.85, suite 0x0001)
FROM rust:1.85-slim AS builder

WORKDIR /build

COPY Cargo.toml ./
COPY src ./src

RUN cargo build --release

FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY --from=builder /build/target/release/lightrcs-peer-bot /usr/local/bin/lightrcs-peer-bot

EXPOSE 8086/tcp

ENTRYPOINT ["/usr/local/bin/lightrcs-peer-bot"]
