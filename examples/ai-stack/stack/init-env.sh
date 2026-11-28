#!/bin/sh
# Create stack/.env with random secrets (once). It lives in the vault.
# Add the cloud API keys to it afterwards (ANTHROPIC_API_KEY, DEEPSEEK_API_KEY).
set -e
f="$(dirname "$0")/.env"
if [ -f "$f" ]; then echo "$f already exists, left as it is."; exit 0; fi
r() { openssl rand -hex 24; }
umask 077
cat > "$f" <<ENV
POSTGRES_PASSWORD=$(r)
LITELLM_MASTER_KEY=sk-$(r)
N8N_ENCRYPTION_KEY=$(r)
WEBUI_SECRET_KEY=$(r)
ANTHROPIC_API_KEY=
DEEPSEEK_API_KEY=
ENV
echo "Created $f (secrets generated; add the cloud API keys there)."
