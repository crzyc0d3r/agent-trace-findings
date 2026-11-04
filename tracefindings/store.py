"""Local-first storage: ingested traces as JSONL, skills as SKILL.md files
with a small JSON record of how they have fared, and handoff notes.

The feedback loop lives here: every newly ingested trace is checked against
the saved skills. If a session ran a skill's steps and failed, that counts
against the skill; past a threshold it is marked ``retired`` so stale
knowledge stops being handed to the next agent.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Optional

from .events import SessionTrace, load_traces, normalise_cmd
from .findings import SkillDraft


@dataclass
class SkillRecord:
    name: str
    steps: List[str]
    status: str = "active"          # active | review | retired
    successes: int = 0
    failures: int = 0
    sources: List[str] = field(default_factory=list)
    last_failure_session: Optional[str] = None
    history: List[bool] = field(default_factory=list)   # outcome of each later observation


class Store:
    def __init__(self, root: str) -> None:
        self.root = root
        self.traces_path = os.path.join(root, "traces.jsonl")
        self.skills_dir = os.path.join(root, "skills")
        self.skills_index = os.path.join(root, "skills.json")
        self.handoff_dir = os.path.join(root, "handoffs")
        os.makedirs(self.skills_dir, exist_ok=True)
        os.makedirs(self.handoff_dir, exist_ok=True)

    # -- traces ---------------------------------------------------------------
    def add_traces(self, traces: List[SessionTrace]) -> int:
        existing = {t.session_id for t in self.traces()}
        new = [t for t in traces if t.session_id not in existing]
        with open(self.traces_path, "a", encoding="utf-8") as f:
            for t in new:
                f.write(t.to_json() + "\n")
        return len(new)

    def traces(self) -> List[SessionTrace]:
        if not os.path.exists(self.traces_path):
            return []
        with open(self.traces_path, encoding="utf-8") as f:
            return load_traces(f)

    # -- skills ---------------------------------------------------------------
    def skills(self) -> Dict[str, SkillRecord]:
        if not os.path.exists(self.skills_index):
            return {}
        with open(self.skills_index, encoding="utf-8") as f:
            return {k: SkillRecord(**v) for k, v in json.load(f).items()}

    def _save_skills(self, skills: Dict[str, SkillRecord]) -> None:
        with open(self.skills_index, "w", encoding="utf-8") as f:
            json.dump({k: asdict(v) for k, v in skills.items()}, f, indent=1)

    def save_drafts(self, drafts: List[SkillDraft]) -> List[str]:
        skills = self.skills()
        written = []
        for d in drafts:
            rec = skills.get(d.name)
            if rec and rec.status == "retired":
                continue  # do not resurrect a skill the feedback loop retired
            if rec is None:
                rec = SkillRecord(d.name, d.steps, successes=d.occurrences, sources=d.sessions)
            else:
                rec.steps, rec.sources = d.steps, sorted(set(rec.sources) | set(d.sessions))
            skills[d.name] = rec
            path = os.path.join(self.skills_dir, d.name, "SKILL.md")
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                f.write(d.to_markdown())
            written.append(path)
        self._save_skills(skills)
        return written

    def apply_feedback(self, traces: List[SessionTrace], retire_after: int = 2) -> List[str]:
        """Check later traces against saved skills. A session that ran a
        skill's steps and then failed counts as a failure; one that ran them
        and succeeded counts as a success. One failure moves a skill to
        ``review``; ``retire_after`` consecutive failures retire it. Returns
        status-change notes."""
        skills = self.skills()
        notes = []
        for tr in traces:
            cmds = [normalise_cmd(e.data.get("cmd", "")) for e in tr.commands]
            for rec in skills.values():
                if tr.session_id in rec.sources:
                    continue
                n = len(rec.steps)
                ran = any(cmds[i:i + n] == rec.steps for i in range(len(cmds) - n + 1))
                if not ran:
                    continue
                if tr.succeeded:
                    rec.successes += 1
                else:
                    rec.failures += 1
                    rec.last_failure_session = tr.session_id
                rec.sources.append(tr.session_id)
                rec.history.append(tr.succeeded)
                recent = rec.history[-retire_after:]
                if len(recent) == retire_after and not any(recent) and rec.status != "retired":
                    rec.status = "retired"
                    notes.append(f"retired skill '{rec.name}': its last {retire_after} uses all failed "
                                 f"(latest: {tr.session_id})")
                elif not tr.succeeded and rec.status == "active":
                    rec.status = "review"
                    notes.append(f"skill '{rec.name}' needs review: failed in session {tr.session_id}")
                elif tr.succeeded and rec.status == "review":
                    rec.status = "active"
                    notes.append(f"skill '{rec.name}' back to active: worked in session {tr.session_id}")
        self._save_skills(skills)
        return notes

    def active_skills(self) -> List[SkillRecord]:
        return [s for s in self.skills().values() if s.status == "active"]

    # -- handoffs -------------------------------------------------------------
    def write_handoff(self, session_id: str, text: str) -> str:
        path = os.path.join(self.handoff_dir, f"{re.sub(r'[^A-Za-z0-9_-]', '_', session_id)}.md")
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        return path
