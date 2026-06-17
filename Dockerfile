# Stage 1: Build target binary
FROM rust:1.96-slim AS builder

WORKDIR /usr/src/app

# Install native dependencies required for compilation
RUN apt-get update && apt-get install -y pkg-config libssl-dev && rm -rf /var/lib/apt/lists/*

# Copy sources and migrations
COPY . .

# Compile release binary
RUN cargo build --release

# Stage 2: Slim runner image
FROM debian:bookworm-slim

# Install runtime dependencies (OpenSSL 3 and CA Certificates)
RUN apt-get update && apt-get install -y ca-certificates libssl3 && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy compiled binary and DB migration scripts
COPY --from=builder /usr/src/app/target/release/short-url-ts /app/short-url-ts
COPY --from=builder /usr/src/app/migrations /app/migrations

EXPOSE 8080

CMD ["/app/short-url-ts"]
