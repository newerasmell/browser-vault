#!/usr/bin/env python3
"""Bench local (or any LiteLLM) models on Bulgarian tasks (tasks_bg.csv).

Standard library only, so it runs both in the agent sandbox and in the
vault's Terminal:

    # sandbox (local-tools, local-bg; key SANDBOX_KEY is set there)
    sh agents/run.sh bench.py --models local-tools,local-bg
    # vault Terminal (uncensored candidates are not allowed in the sandbox)
    python3 agents/bench.py --models local-hermes,local-uncensored,local-tools

Without OPENAI_API_KEY it uses BENCH_KEY from stack/.env and LiteLLM at
http://127.0.0.1:4000/v1. Rows are appended to results.csv (agents/work/
outside the sandbox, /work inside); a summary per model is printed.

Checks (column `check`): label (answer is one of `expected`, `|`-separated),
json (valid JSON whose keys contain the expected values, `k=v;k=v`),
tool (first tool call `name:arg=substring`), contains (answer contains
`expected`), bulgarian (≥ `expected` characters, ≥ 70 % Cyrillic letters;
quality is for a human to judge from the answer column).
"""

import argparse
import csv
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent

TOOLS = [
    {"type": "function", "function": {
        "name": "get_weather", "description": "Weather forecast for a city.",
        "parameters": {"type": "object", "properties": {
            "city": {"type": "string"}, "day": {"type": "string"}}, "required": ["city"]}}},
    {"type": "function", "function": {
        "name": "send_email", "description": "Send an e-mail.",
        "parameters": {"type": "object", "properties": {
            "to": {"type": "string"}, "subject": {"type": "string"}, "body": {"type": "string"}},
            "required": ["to", "subject", "body"]}}},
    {"type": "function", "function": {
        "name": "create_task", "description": "Create a to-do task.",
        "parameters": {"type": "object", "properties": {
            "title": {"type": "string"}, "due": {"type": "string"}}, "required": ["title"]}}},
]


def env_file_key() -> str:
    env = HERE.parent / "stack" / ".env"
    if env.exists():
        for line in env.read_text(encoding="utf-8").splitlines():
            if line.startswith("BENCH_KEY="):
                return line.split("=", 1)[1].strip()
    return ""


def chat(base: str, key: str, body: dict, timeout: int):
    req = urllib.request.Request(base.rstrip("/") + "/chat/completions",
                                 data=json.dumps(body).encode(), method="POST",
                                 headers={"Authorization": f"Bearer {key}",
                                          "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def strip_think(text: str) -> str:
    return re.sub(r"<think>.*?</think>", "", text or "", flags=re.S).strip()


def parse_json(text: str):
    t = strip_think(text)
    t = re.sub(r"^```(?:json)?\s*|\s*```$", "", t.strip())
    m = re.search(r"\{.*\}", t, flags=re.S)
    return json.loads(m.group(0) if m else t)


def norm(s) -> str:
    return re.sub(r"[\s.,„“\"'!]+", "", str(s)).lower()


def judge(check: str, expected: str, msg: dict):
    """(ok, note): ok is 1/0, or '' when only a human can judge."""
    text = strip_think(msg.get("content") or "")
    if check == "label":
        labels = [l.strip().lower() for l in expected.split("|")]
        answer = norm(text)
        return (1 if answer in [norm(l) for l in labels] else 0), ""
    if check == "json":
        try:
            data = parse_json(text)
        except Exception:
            return 0, "invalid JSON"
        for pair in expected.split(";"):
            k, v = pair.split("=", 1)
            if k not in data or norm(v) not in norm(data[k]):
                return 0, f"{k}={data.get(k)!r}"
        return 1, ""
    if check == "tool":
        name, _, cond = expected.partition(":")
        calls = msg.get("tool_calls") or []
        if not calls:
            return 0, "no tool call"
        fn = calls[0].get("function", {})
        if fn.get("name") != name:
            return 0, f"called {fn.get('name')}"
        try:
            args = json.loads(fn.get("arguments") or "{}")
        except Exception:
            return 0, "bad arguments"
        arg, _, sub = cond.partition("=")
        return (1 if norm(sub) in norm(args.get(arg, "")) else 0), json.dumps(args, ensure_ascii=False)[:120]
    if check == "contains":
        return (1 if norm(expected) in norm(text) else 0), ""
    if check == "bulgarian":
        letters = [c for c in text if c.isalpha()]
        cyr = sum(1 for c in letters if "Ѐ" <= c <= "ӿ")
        ratio = cyr / len(letters) if letters else 0
        ok = len(text) >= int(expected) and ratio >= 0.7
        return ("" if ok else 0), f"cyrillic {ratio:.0%}, {len(text)} chars" + ("" if ok else " (too short / not Bulgarian)")
    return "", "unknown check"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--models", default=os.environ.get("BENCH_MODELS", "local-tools"))
    ap.add_argument("--tasks", default=str(HERE / "tasks_bg.csv"))
    ap.add_argument("--out", default=None)
    ap.add_argument("--timeout", type=int, default=300)
    a = ap.parse_args()

    base = os.environ.get("OPENAI_BASE_URL", "http://127.0.0.1:4000/v1")
    key = os.environ.get("OPENAI_API_KEY") or env_file_key()
    if not key:
        print("No key: set OPENAI_API_KEY or run `python3 stack/keys.py init` (BENCH_KEY).", file=sys.stderr)
        return 2
    out = Path(a.out) if a.out else (Path("/work") if Path("/work").is_dir() else HERE / "work") / "results.csv"
    out.parent.mkdir(parents=True, exist_ok=True)
    tasks = list(csv.DictReader(open(a.tasks, encoding="utf-8")))
    models = [m.strip() for m in a.models.split(",") if m.strip()]
    fields = ["time", "model", "id", "category", "check", "ok", "note", "latency_s",
              "prompt_tokens", "completion_tokens", "answer", "error"]
    new = not out.exists()
    summary = {}
    with open(out, "a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        if new:
            w.writeheader()
        for model in models:
            print(f"\n== {model} ==")
            for t in tasks:
                body = {"model": model, "temperature": 0, "max_tokens": 700,
                        "messages": [{"role": "user", "content": t["prompt"]}]}
                if t["check"] == "tool":
                    body["tools"] = TOOLS
                if t["check"] == "json":
                    body["response_format"] = {"type": "json_object"}
                row = {"time": time.strftime("%Y-%m-%d %H:%M:%S"), "model": model, "id": t["id"],
                       "category": t["category"], "check": t["check"]}
                start = time.monotonic()
                try:
                    r = chat(base, key, body, a.timeout)
                    msg = r["choices"][0]["message"]
                    ok, note = judge(t["check"], t["expected"], msg)
                    u = r.get("usage") or {}
                    row.update(ok=ok, note=note, prompt_tokens=u.get("prompt_tokens"),
                               completion_tokens=u.get("completion_tokens"),
                               answer=(strip_think(msg.get("content") or "") or json.dumps(
                                   msg.get("tool_calls"), ensure_ascii=False))[:600])
                except urllib.error.HTTPError as e:
                    row.update(ok=0, error=f"HTTP {e.code}: {e.read()[:200].decode('utf-8', 'replace')}")
                except Exception as e:
                    row.update(ok=0, error=f"{type(e).__name__}: {e}"[:200])
                row["latency_s"] = round(time.monotonic() - start, 2)
                w.writerow(row)
                f.flush()
                s = summary.setdefault(model, {"ok": 0, "scored": 0, "human": 0, "time": 0.0, "n": 0})
                s["n"] += 1
                s["time"] += row["latency_s"]
                if row["ok"] == "":
                    s["human"] += 1
                else:
                    s["scored"] += 1
                    s["ok"] += int(row["ok"])
                mark = {1: "ok", 0: "FAIL", "": "review"}[row["ok"]]
                print(f"  {t['id']:6} {mark:6} {row['latency_s']:6.1f}s  {row.get('note') or row.get('error') or ''}")
    print("\nmodel                 auto-score   to review   avg time")
    for m, s in summary.items():
        print(f"{m:20}  {s['ok']:3}/{s['scored']:<3}      {s['human']:3}        {s['time'] / max(s['n'], 1):6.1f}s")
    print(f"\nrows appended to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
