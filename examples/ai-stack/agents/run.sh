#!/bin/sh
# Run an agent script from agents/ in the sandbox container:
#   sh agents/run.sh hello_agent.py "your task"
# Model: AGENT_MODEL=local-bg sh agents/run.sh ...   (default: local-tools)
# The first run builds the image (needs internet); later runs are offline.
set -e
cd "$(dirname "$0")/.."
[ -n "$1" ] || { echo "usage: sh agents/run.sh <script.py> [args...]"; exit 2; }
script="$1"; shift
mkdir -p agents/work
exec docker compose -f stack/compose.yml --env-file stack/.env run --rm \
  -e AGENT_MODEL="${AGENT_MODEL:-local-tools}" agent python "/agents/$script" "$@"
