#!/bin/bash
# Trace check for workspace (and other) vaults: lists every file in your
# home folder that changed while you worked, outside the vault itself.
#
#   leakcheck.sh start     before unlocking the vault
#   ... work in the vault, then lock it ...
#   leakcheck.sh report    after locking
#
# Run it once without touching the vault first (start, wait a few minutes,
# report): that shows what macOS changes on its own anyway. Only reads
# file names and times; changes nothing.
set -u
MARK="${TMPDIR:-/tmp}/bv-leakcheck.mark"
case "${1:-}" in
  start)
    touch "$MARK"
    echo "Marker set $(date '+%H:%M:%S'). Work in the vault, lock it, then run: $0 report"
    ;;
  report)
    [ -f "$MARK" ] || { echo "Run '$0 start' first."; exit 1; }
    echo "Files in ~ changed since $(stat -f '%Sm' "$MARK") (vault contents excluded):"
    echo
    # -xdev: never descend into a mounted vault; the encrypted image's
    # bands are left out (they change, but say nothing).
    find "$HOME" -xdev -newer "$MARK" -type f \
      -not -path '*/vaults/*/image.sparsebundle/*' \
      -not -path "$MARK" 2>/dev/null \
      | sed "s|^$HOME|~|" | sort > "${MARK}.list"
    total=$(wc -l < "${MARK}.list" | tr -d ' ')
    echo "By folder:"
    awk -F/ '{ p=$2; if ($2=="Library" && NF>3) p=$2"/"$3; c[p]++ } END { for (k in c) printf "  %5d  ~/%s\n", c[k], k }' "${MARK}.list" | sort -rn | head -25
    echo
    echo "Worth a look (names of tools used in the workspace):"
    grep -i -E 'claude|docker|colima|lima|ollama|lmstudio|npm|pip|pycache|zsh_history|zsh_sessions|bash_history|python_history|node_repl|psql|n8n|litellm|webui|Terminal.savedState|hermes' "${MARK}.list" | head -60 || true
    echo
    echo "$total file(s) changed in total. Full list: ${MARK}.list"
    ;;
  *)
    echo "usage: $0 start|report"; exit 1 ;;
esac
