#!/usr/bin/env python3
"""Check the stack's model rules (needs PyYAML; run where it is installed,
e.g. in CI or `pip install pyyaml`):

- every fallback and key scope names a real model;
- local models fall back only to local ones, cloud only to cloud;
- the sandbox / n8n keys never reach an uncensored model, directly or
  through a fallback;
- agent keys (template) exclude uncensored models.
"""

import json
import sys
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
cfg = yaml.safe_load((HERE / "stack/litellm-config.yaml").read_text(encoding="utf-8"))
keys = json.loads((HERE / "stack/keys.json").read_text(encoding="utf-8"))

models = {m["model_name"]: m["litellm_params"]["model"] for m in cfg["model_list"]}
local = {n for n, m in models.items() if m.startswith(("ollama/", "ollama_chat/"))}
errors = []

fallbacks = {}
for entry in cfg.get("router_settings", {}).get("fallbacks", []):
    for src, targets in entry.items():
        fallbacks[src] = targets
        for t in [src, *targets]:
            if t not in models:
                errors.append(f"fallback names unknown model {t}")
        for t in targets:
            if (src in local) != (t in local):
                errors.append(f"fallback crosses local/cloud: {src} -> {t}")


def reachable(names):
    seen, todo = set(), list(names)
    while todo:
        n = todo.pop()
        if n not in seen:
            seen.add(n)
            todo.extend(fallbacks.get(n, []))
    return seen


uncensored = set(keys["uncensored"])
for alias, k in keys["keys"].items():
    for m in k["models"]:
        if m not in models:
            errors.append(f"key {alias} names unknown model {m}")
for alias in ("sandbox", "n8n"):
    scope = keys["keys"][alias]["models"]
    if not scope:
        errors.append(f"key {alias} must list its models (empty = all)")
    hit = reachable(scope) & uncensored
    if hit:
        errors.append(f"key {alias} reaches uncensored {sorted(hit)}")
    outside = reachable(scope) - set(scope)
    if outside:
        errors.append(f"key {alias}: fallbacks lead outside its scope: {sorted(outside)}")
if set(keys["agent_template"]["models"]) & uncensored:
    errors.append("agent template includes an uncensored model")
for m in uncensored:
    if m not in local:
        errors.append(f"uncensored model {m} is not local")

if errors:
    print("\n".join("FAIL: " + e for e in errors))
    sys.exit(1)
print(f"ok: {len(models)} models ({len(local)} local), {len(fallbacks)} fallback rules, "
      f"{len(keys['keys'])} key scopes")
