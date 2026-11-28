"""Example agent: works on files in its sandbox folder with tool calls.

    sh agents/run.sh hello_agent.py "Create notes.md with three ideas for X"

It can only list, read and write files under /work (agents/work in the
project), and reach nothing but LiteLLM. Every step is printed.
"""

import json
import os
import sys
from pathlib import Path

from openai import OpenAI

WORK = Path(os.environ.get("AGENT_WORK", "/work")).resolve()
MODEL = os.environ.get("AGENT_MODEL", "local-tools")
MAX_STEPS = 12


def inside(rel: str) -> Path:
    p = (WORK / rel).resolve()
    if p != WORK and WORK not in p.parents:
        raise ValueError("path outside the work folder")
    return p


def list_files() -> str:
    files = sorted(str(p.relative_to(WORK)) for p in WORK.rglob("*") if p.is_file())
    return "\n".join(files) or "(empty)"


def read_file(path: str) -> str:
    return inside(path).read_text(encoding="utf-8")[:20000]


def write_file(path: str, content: str) -> str:
    p = inside(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    return f"wrote {len(content)} characters to {path}"


TOOLS = {"list_files": list_files, "read_file": read_file, "write_file": write_file}
SPECS = [
    {"type": "function", "function": {
        "name": "list_files", "description": "List the files in the work folder.",
        "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {
        "name": "read_file", "description": "Read a text file from the work folder.",
        "parameters": {"type": "object", "properties": {"path": {"type": "string"}},
                       "required": ["path"]}}},
    {"type": "function", "function": {
        "name": "write_file", "description": "Create or overwrite a text file in the work folder.",
        "parameters": {"type": "object", "properties": {
            "path": {"type": "string"}, "content": {"type": "string"}},
            "required": ["path", "content"]}}},
]


def run(task: str, client: OpenAI) -> str:
    messages = [
        {"role": "system", "content": (
            "You are a careful assistant working in a folder of text files. "
            "Use the tools to look at and change files. Answer in the user's "
            "language. When the task is done, reply with a short summary.")},
        {"role": "user", "content": task},
    ]
    for step in range(1, MAX_STEPS + 1):
        reply = client.chat.completions.create(model=MODEL, messages=messages, tools=SPECS)
        msg = reply.choices[0].message
        if not msg.tool_calls:
            return msg.content or ""
        messages.append({"role": "assistant", "content": msg.content or "",
                         "tool_calls": [c.model_dump() for c in msg.tool_calls]})
        for call in msg.tool_calls:
            name = call.function.name
            try:
                args = json.loads(call.function.arguments or "{}")
                result = TOOLS[name](**args)
            except Exception as e:  # report to the model, keep going
                result = f"error: {e}"
            print(f"[{step}] {name}({', '.join(f'{k}={str(v)[:40]!r}' for k, v in args.items()) if isinstance(args, dict) else ''}) -> {result[:80]!r}")
            messages.append({"role": "tool", "tool_call_id": call.id, "content": result})
    return "(stopped: too many steps)"


if __name__ == "__main__":
    task = " ".join(sys.argv[1:]) or "List the files and create hello.md with a greeting in Bulgarian."
    print(f"model: {MODEL}\ntask: {task}\n")
    print(run(task, OpenAI()))
