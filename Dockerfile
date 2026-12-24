# Image for the ZeroDrop relay. Built and deployed by Fly.io (see fly.toml).

FROM rust:1-bookworm AS builder
WORKDIR /app

COPY Cargo.toml ./
COPY server ./server
# The workspace needs the client manifest to resolve, but not its code.
COPY client/Cargo.toml ./client/Cargo.toml
RUN mkdir -p client/src && echo "fn main() {}" > client/src/main.rs

# zerodrop-local is the standalone relay; zerodrop-server only runs on Shuttle.
RUN cargo build --release -p zerodrop-server --bin zerodrop-local

FROM debian:bookworm-slim
RUN useradd --system --no-create-home relay
COPY --from=builder /app/target/release/zerodrop-local /usr/local/bin/zerodrop-relay

ENV RUST_LOG=info
USER relay
EXPOSE 8080
CMD ["zerodrop-relay"]
