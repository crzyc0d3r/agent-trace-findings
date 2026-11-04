"""Handoff notes: resume a session in a *different* harness without
re-explaining the repository or retracing failed approaches."""
from __future__ import annotations

from typing import List

from .events import SessionTrace
from .findings import _redact
from .store import SkillRecord


def build_handoff(tr: SessionTrace, skills: List[SkillRecord]) -> str:
    cmds = tr.commands
    failed = [e for e in cmds if e.data.get("exit_code", 0) != 0]
    ok = [e for e in cmds if e.data.get("exit_code", 0) == 0]
    edits = sorted({e.data.get("path", "") for e in tr.of("file_edit")})
    errors = tr.of("error")
    lines = [f"# Handoff from {tr.harness} session {tr.session_id}", "",
             f"- Repository: `{tr.repo or 'unknown'}`",
             f"- Model used: {tr.model or 'unknown'}",
             f"- Outcome so far: {'succeeded' if tr.succeeded else 'NOT finished'}", "",
             "## Goal", "", _redact(tr.first_prompt) or "(no prompt recorded)", ""]
    if edits:
        lines += ["## Files touched", ""] + [f"- `{p}`" for p in edits] + [""]
    if failed:
        lines += ["## Approaches that failed (do not retry unchanged)", ""]
        for e in failed:
            out = (e.data.get("output") or "").strip().splitlines()
            lines.append(f"- `{_redact(e.data['cmd'].strip())}` -> exit {e.data.get('exit_code')}"
                         + (f": {_redact(out[-1])[:120]}" if out else ""))
        lines.append("")
    if ok:
        lines += ["## Commands that worked", ""] + [f"- `{_redact(e.data['cmd'].strip())}`" for e in ok[-6:]] + [""]
    if errors:
        lines += ["## Errors seen", ""] + [f"- {e.data.get('message', '')[:160]}" for e in errors[-3:]] + [""]
    last = tr.events[-1] if tr.events else None
    if last is not None:
        state = {"command": lambda: f"last command `{last.data.get('cmd', '')[:80]}` exited {last.data.get('exit_code')}",
                 "error": lambda: f"last event was an error: {last.data.get('message', '')[:120]}",
                 "response": lambda: f"agent's last message: {last.data.get('text', '')[:160]}"}
        lines += ["## Current state", "", state.get(last.kind, lambda: f"last event: {last.kind}")(), ""]
    relevant = [s for s in skills if s.status == "active"]
    if relevant:
        lines += ["## Skills available", ""] + [f"- {s.name}: " + " -> ".join(f"`{c}`" for c in s.steps) for s in relevant] + [""]
    lines += ["## Next session: start here", "",
              "1. Read the failed approaches above before trying anything.",
              "2. Reproduce the current state (run the last command) before changing files.",
              "3. Continue from the goal; record what you try so the next handoff is accurate.", ""]
    return "\n".join(lines)
