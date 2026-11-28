# AI stack for a Workspace vault

Copied into a Workspace vault's project folder: Colima (Docker), Ollama,
and a compose stack with LiteLLM, Postgres + pgvector, n8n and Open WebUI.
`services.toml` starts them on unlock and stops them on lock; everything
(VM disk, volumes, models, secrets in `stack/.env`) stays in the vault.

- `stack/init-env.sh` creates `stack/.env` with random secrets; cloud API
  keys are added there by hand. Never commit it.
- Ports (127.0.0.1 only): LiteLLM 4000, Open WebUI 3000, n8n 5678,
  Postgres 5432. Ollama 11434 runs on the Mac (Metal), not in Docker.
- Models (Nov 2026): `qwen3.5:9b-q4_K_M` (local-tools),
  BgGPT 3.0 12B `hf.co/INSAIT-Institute/BgGPT-Gemma-3-12B-IT-GGUF:Q4_K_M`
  copied to `bggpt-12b` (local-bg), `bge-m3` (local-embed).
