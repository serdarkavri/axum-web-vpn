FROM rust:slim-bookworm AS builder
WORKDIR /app
RUN apt-get update && apt-get install -y pkg-config && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml ./
COPY src ./src
RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/axum-web-vpn /usr/local/bin/axum-web-vpn

ENV VPN_PSK="COK_GUCLU_BIR_SIFRE"
ENV WS_PATH="/api/v2/stream"
ENV DASHBOARD_PATH="/panel-gizli-9x"

EXPOSE 8080
CMD ["sh", "-c", "axum-web-vpn server --no-tun --bind 0.0.0.0:${PORT:-8080} --ws-path ${WS_PATH} --dashboard-path ${DASHBOARD_PATH}"]
