"""Adapters from three harness log formats to ``SessionTrace``.

The formats are simplified stand-ins for what real harnesses write, chosen so
that each one differs in structure the way real logs do:

* ``claude-code``: JSONL, one message per line with ``type`` in
  ``user | assistant | tool_use | tool_result | system``
* ``cursor``: a single JSON document with ``session`` metadata and a ``steps``
  array of ``{role, tool, input, output}``
* ``codex``: JSONL event stream with an ``event`` field
  (``prompt | command | edit | approval | mcp_connect | error``)

Add a harness by writing one function ``parse_<name>(text) -> SessionTrace``
and registering it in ``ADAPTERS``.
"""
from __future__ import annotations

import json
from typing import Callable, Dict, List

from .events import Event, SessionTrace


def _rows(text: str) -> List[dict]:
    return [json.loads(l) for l in text.splitlines() if l.strip()]


def parse_claude_code(text: str) -> SessionTrace:
    rows = _rows(text)
    meta = next((r for r in rows if r.get("type") == "system"), {})
    tr = SessionTrace(meta.get("session_id", "cc-unknown"), "claude-code", meta.get("cwd", ""),
                      meta.get("model", ""))
    if meta.get("model"):
        tr.events.append(Event("model", meta.get("ts", 0), {"name": meta["model"]}))
    pending: Dict[str, dict] = {}
    for r in rows:
        t, ts = r.get("type"), r.get("ts", 0)
        if t == "user":
            tr.events.append(Event("prompt", ts, {"text": r.get("text", "")}))
        elif t == "assistant":
            tr.events.append(Event("response", ts, {"text": r.get("text", "")}))
        elif t == "tool_use":
            pending[r["id"]] = r
            if r["name"] in ("Read", "Grep", "Glob", "LS") and r.get("approved") is not None:
                tr.events.append(Event("approval", ts, {"tool": r["name"], "granted": bool(r["approved"])}))
            if r["name"] in ("Edit", "Write"):
                tr.events.append(Event("file_edit", ts, {"path": r["input"].get("path", ""), "op": "edit"}))
            if r["name"].startswith("mcp__"):
                server = r["name"].split("__")[1]
                tr.events.append(Event("mcp", ts, {"server": server, "url": r.get("server_url", "")}))
        elif t == "tool_result":
            call = pending.pop(r.get("tool_use_id"), None)
            if call and call["name"] == "Bash":
                tr.events.append(Event("command", ts, {"cmd": call["input"].get("command", ""),
                                                        "exit_code": r.get("exit_code", 0),
                                                        "output": r.get("output", "")}))
            elif r.get("is_error"):
                tr.events.append(Event("error", ts, {"message": r.get("output", "")}))
    return tr


def parse_cursor(text: str) -> SessionTrace:
    doc = json.loads(text)
    s = doc.get("session", {})
    tr = SessionTrace(s.get("id", "cursor-unknown"), "cursor", s.get("workspace", ""), s.get("model", ""))
    if s.get("model"):
        tr.events.append(Event("model", s.get("started", 0), {"name": s["model"]}))
    for i, step in enumerate(doc.get("steps", [])):
        ts = step.get("ts", i)
        role, tool = step.get("role"), step.get("tool")
        if role == "user":
            tr.events.append(Event("prompt", ts, {"text": step.get("content", "")}))
        elif role == "assistant" and not tool:
            tr.events.append(Event("response", ts, {"text": step.get("content", "")}))
        elif tool == "terminal":
            tr.events.append(Event("command", ts, {"cmd": step["input"], "exit_code": step.get("exit_code", 0),
                                                    "output": step.get("output", "")}))
        elif tool == "edit_file":
            tr.events.append(Event("file_edit", ts, {"path": step["input"], "op": step.get("op", "edit")}))
        elif tool == "mcp":
            tr.events.append(Event("mcp", ts, {"server": step["input"], "url": step.get("url", "")}))
        if step.get("approval") is not None:
            tr.events.append(Event("approval", ts, {"tool": tool or role, "granted": bool(step["approval"])}))
        if step.get("error"):
            tr.events.append(Event("error", ts, {"message": step["error"]}))
    return tr


def parse_codex(text: str) -> SessionTrace:
    rows = _rows(text)
    head = rows[0] if rows and rows[0].get("event") == "session_start" else {}
    tr = SessionTrace(head.get("id", "codex-unknown"), "codex", head.get("repo", ""), head.get("model", ""))
    if head.get("model"):
        tr.events.append(Event("model", head.get("ts", 0), {"name": head["model"]}))
    for r in rows:
        ev, ts = r.get("event"), r.get("ts", 0)
        if ev == "prompt":
            tr.events.append(Event("prompt", ts, {"text": r.get("text", "")}))
        elif ev == "message":
            tr.events.append(Event("response", ts, {"text": r.get("text", "")}))
        elif ev == "command":
            tr.events.append(Event("command", ts, {"cmd": r["cmd"], "exit_code": r.get("exit_code", 0),
                                                    "output": r.get("stdout", "") + r.get("stderr", "")}))
        elif ev == "edit":
            tr.events.append(Event("file_edit", ts, {"path": r["path"], "op": r.get("op", "edit")}))
        elif ev == "approval":
            tr.events.append(Event("approval", ts, {"tool": r.get("tool", ""), "granted": bool(r.get("granted"))}))
        elif ev == "mcp_connect":
            tr.events.append(Event("mcp", ts, {"server": r.get("server", ""), "url": r.get("url", "")}))
        elif ev == "error":
            tr.events.append(Event("error", ts, {"message": r.get("message", "")}))
    return tr


ADAPTERS: Dict[str, Callable[[str], SessionTrace]] = {
    "claude-code": parse_claude_code,
    "cursor": parse_cursor,
    "codex": parse_codex,
}


def detect_format(text: str) -> str:
    stripped = text.lstrip()
    if stripped.startswith("{") and '"steps"' in stripped[:5000] and "\n{" not in stripped.strip():
        return "cursor"
    first = stripped.splitlines()[0] if stripped else "{}"
    try:
        row = json.loads(first)
    except json.JSONDecodeError:
        raise ValueError("unrecognised trace format")
    if "event" in row:
        return "codex"
    if "type" in row:
        return "claude-code"
    raise ValueError("unrecognised trace format")


def parse(text: str, fmt: str = "auto") -> SessionTrace:
    fmt = detect_format(text) if fmt == "auto" else fmt
    return ADAPTERS[fmt](text)
