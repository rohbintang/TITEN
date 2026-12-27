# ---- tahap build ----
FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY templates ./templates
COPY assets ./assets
RUN cargo build --release

# ---- tahap runtime ----
FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 1001 --create-home titen
COPY --from=build /src/target/release/titen /usr/local/bin/titen
RUN mkdir /data && chown titen /data
VOLUME /data
ENV TITEN_DATA=/data
ENV TITEN_ADDR=0.0.0.0:8800
USER titen
EXPOSE 8800
CMD ["titen"]
