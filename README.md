# TITEN

A small, self-hosted AIOps helper for incident intelligence and AI-assisted RCA, built on
top of monitoring you already have (Prometheus, Alertmanager, Loki). Written in Rust,
single binary, SQLite storage.

## What it does

- Setup wizard — configure everything in the browser, no config file editing
- Connects to Prometheus, Alertmanager (webhook), and Loki (optional), read-only
- Deduplicates and groups related alerts, turns critical groups into incidents
- Incident timeline with evidence (metrics, logs, alerts)
- Optional RCA analysis via a self-hosted model (Ollama / llama.cpp) or a paid
  OpenAI-compatible API — always with evidence per hypothesis; the core app works
  without any AI service
- Guided investigation (six questions) and recommendations (manual action only)
- Incident reports exported as HTML and JSON
- Basic security: encrypted credentials, admin/operator roles, audit trail

## Build and run

```
cargo build --release
TITEN_DATA=data TITEN_ADDR=0.0.0.0:8800 ./target/release/titen
```

Open http://localhost:8800 and follow the setup wizard. Point Alertmanager at
`http://<host>:8800/webhook/alertmanager` (the wizard shows a config snippet).

## Requirements

- Rust toolchain (build only)
- Existing Prometheus and Alertmanager; Loki optional
- Optional for RCA: self-hosted Ollama/llama.cpp, or a paid OpenAI-compatible API

## Notes

- Data lives in `TITEN_DATA` (SQLite + encryption key file).
- No automatic remediation: TITEN explains and recommends, you act.
- MVP state — expect rough edges; tested with `cargo test` and an end-to-end smoke run.
