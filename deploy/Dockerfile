# Build stage. Pin mengikuti rust-version workspace.
FROM rust:1.99-bookworm AS build
WORKDIR /src
COPY Cargo.toml ./
COPY Cargo.lock ./
COPY crates ./crates
RUN cargo build --release -p sigapd

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates nftables iptables \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/sigapd /usr/local/bin/sigapd
RUN install -d -m 0755 /var/lib/sigap /etc/sigap
VOLUME ["/var/lib/sigap"]
ENTRYPOINT ["/usr/local/bin/sigapd", "--config", "/etc/sigap/config.toml"]
