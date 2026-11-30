#!/usr/bin/env python3
"""LiteLLM virtual keys for the AI stack (standard library only).

    python3 stack/keys.py init                  # keys from stack/keys.json → stack/.env
    python3 stack/keys.py agent NAME [--models local-tools,claude-haiku] [--budget 5]
    python3 stack/keys.py list                  # aliases, models, spend, budget
    python3 stack/keys.py check                 # GET /v1/models with each key in .env

Talks to LiteLLM at http://127.0.0.1:4000 with LITELLM_MASTER_KEY from
stack/.env. Run it in the vault's Terminal while the stack is running.
"""

import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
ENV = HERE / ".env"
SPEC = json.loads((HERE / "keys.json").read_text(encoding="utf-8"))
BASE = os.environ.get("LITELLM_URL", "http://127.0.0.1:4000")


def read_env() -> dict:
    out = {}
    if ENV.exists():
        for line in ENV.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.split("=", 1)
                out[k.strip()] = v.strip()
    return out


def set_env(name: str, value: str) -> None:
    lines = ENV.read_text(encoding="utf-8").splitlines() if ENV.exists() else []
    lines = [l for l in lines if not l.startswith(name + "=")] + [f"{name}={value}"]
    tmp = ENV.with_suffix(".tmp")
    old = os.umask(0o077)
    try:
        tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
    finally:
        os.umask(old)
    os.replace(tmp, ENV)


def call(method: str, path: str, key: str, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method, headers={
        "Authorization": f"Bearer {key}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        raise SystemExit(f"LiteLLM {method} {path}: HTTP {e.code}: {e.read()[:300]!r}")
    except urllib.error.URLError as e:
        raise SystemExit(f"LiteLLM is not reachable at {BASE} ({e.reason}). Are the services running?")


def master() -> str:
    k = read_env().get("LITELLM_MASTER_KEY", "")
    if not k:
        raise SystemExit("LITELLM_MASTER_KEY missing in stack/.env (run: sh stack/init-env.sh)")
    return k


def generate(alias: str, models: list, budget=None, duration=None, note="") -> str:
    body = {"key_alias": alias, "models": models, "metadata": {"note": note}}
    if budget is not None:
        body["max_budget"] = budget
    if duration:
        body["budget_duration"] = duration
    return call("POST", "/key/generate", master(), body)["key"]


def cmd_init() -> None:
    env = read_env()
    for alias, k in SPEC["keys"].items():
        if env.get(k["env"]):
            print(f"{alias}: already in .env ({k['env']}), kept")
            continue
        key = generate(alias, k["models"], note=k.get("note", ""))
        set_env(k["env"], key)
        print(f"{alias}: created → {k['env']} ({', '.join(k['models']) or 'all models'})")
    print("Done. Press “Restart services” so n8n and Open WebUI get their keys.")


def cmd_agent(args: list) -> None:
    if not args or args[0].startswith("-"):
        raise SystemExit("usage: keys.py agent NAME [--models a,b] [--budget USD]")
    name, rest = args[0], args[1:]
    t = SPEC["agent_template"]
    models, budget = list(t["models"]), t["max_budget"]
    while rest:
        flag = rest.pop(0)
        if flag == "--models" and rest:
            models = [m.strip() for m in rest.pop(0).split(",") if m.strip()]
        elif flag == "--budget" and rest:
            budget = float(rest.pop(0))
        else:
            raise SystemExit(f"unknown option {flag}")
    bad = [m for m in models if m in SPEC["uncensored"]]
    if bad:
        raise SystemExit(f"agents may not use {', '.join(bad)} (stack/keys.json: uncensored)")
    key = generate(f"agent-{name}", models, budget, t.get("budget_duration"), t.get("note", ""))
    print(f"agent-{name}: {', '.join(models)}; budget {budget} USD / {t.get('budget_duration')}")
    print(key)


def cmd_list() -> None:
    r = call("GET", "/key/list?return_full_object=true&size=100", master())
    for k in r.get("keys", []):
        if isinstance(k, dict):
            print(f"{k.get('key_alias')}: models={k.get('models') or 'all'} "
                  f"spend={k.get('spend')} budget={k.get('max_budget')}")


def cmd_check() -> None:
    env = read_env()
    for alias, k in SPEC["keys"].items():
        key = env.get(k["env"])
        if not key:
            print(f"{alias}: no key in .env")
            continue
        names = sorted(m["id"] for m in call("GET", "/v1/models", key).get("data", []))
        print(f"{alias}: {', '.join(names)}")


if __name__ == "__main__":
    a = sys.argv[1:]
    {"init": lambda: cmd_init(), "agent": lambda: cmd_agent(a[1:]),
     "list": lambda: cmd_list(), "check": lambda: cmd_check()}.get(
        a[0] if a else "", lambda: print(__doc__))()
