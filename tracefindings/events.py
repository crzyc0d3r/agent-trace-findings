"""Normalised session traces.

Every coding-agent harness logs differently; everything in this package works
on the one shape below. An ``Event`` is one thing that happened in a session:

    kind       data keys
    prompt     text
    response   text
    command    cmd, exit_code, output
    file_edit  path, op (edit|create|delete)
    approval   tool, granted (bool)
    mcp        server, url
    model      name
    error      message
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, Iterable, List, Optional


@dataclass
class Event:
    kind: str
    ts: float
    data: Dict[str, Any] = field(default_factory=dict)


@dataclass
class SessionTrace:
    session_id: str
    harness: str
    repo: str = ""
    model: str = ""
    events: List[Event] = field(default_factory=list)

    # -- convenience views ------------------------------------------------
    def of(self, kind: str) -> List[Event]:
        return [e for e in self.events if e.kind == kind]

    @property
    def commands(self) -> List[Event]:
        return self.of("command")

    @property
    def first_prompt(self) -> str:
        p = self.of("prompt")
        return p[0].data.get("text", "") if p else ""

    @property
    def tool_calls(self) -> int:
        return sum(1 for e in self.events if e.kind in ("command", "file_edit"))

    @property
    def succeeded(self) -> bool:
        """A session counts as successful if its last command exited 0 and no
        error event follows it."""
        last_cmd = self.commands[-1] if self.commands else None
        if last_cmd is None:
            return not self.of("error")
        later_errors = [e for e in self.of("error") if e.ts > last_cmd.ts]
        return last_cmd.data.get("exit_code", 1) == 0 and not later_errors

    def to_json(self) -> str:
        return json.dumps(asdict(self))

    @staticmethod
    def from_json(text: str) -> "SessionTrace":
        d = json.loads(text)
        return SessionTrace(d["session_id"], d["harness"], d.get("repo", ""), d.get("model", ""),
                            [Event(**e) for e in d["events"]])


def normalise_cmd(cmd: str) -> str:
    """Collapse arguments that vary between runs (paths, hashes, numbers) so
    recurring workflows line up across sessions."""
    import re
    c = cmd.strip()
    c = re.sub(r'"[^"]*"|\'[^\']*\'', "<str>", c)
    c = re.sub(r"\b[0-9a-f]{7,40}\b", "<hash>", c)
    c = re.sub(r"(?<=\s)/[^\s]+", "<path>", c)
    c = re.sub(r"\b\d+\b", "<n>", c)
    return c


def load_traces(lines: Iterable[str]) -> List[SessionTrace]:
    return [SessionTrace.from_json(line) for line in lines if line.strip()]
