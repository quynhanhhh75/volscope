FROM rust:1.79-slim
WORKDIR /app
COPY Cargo.toml .
COPY src ./src
RUN cargo build --release && cp target/release/volscope-emu-core /usr/local/bin/
CMD ["volscope-emu-core"]
