"""Turn normalised traces into findings in three categories.

* **security** -- risky things an agent did: secrets pasted into prompts,
  destructive commands, permission bypasses, connections to MCP servers that
  are not on the allowlist
* **skill** -- workflows worth reusing: a command sequence that recurs across
  sessions and ended well
* **behavior** -- patterns in how you work with agents: retry loops,
  abandoned sessions, approvals for read-only tools, expensive models on
  simple tasks

Each finding names the session it came from and suggests a fix, so it can be
acted on without re-reading the trace.
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field, asdict
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .events import SessionTrace, normalise_cmd

SECRET_PATTERNS = [
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("AWS secret key", re.compile(r"(?i)\bsecret\b[^A-Za-z0-9]{0,6}[A-Za-z0-9/+]{40}\b")),
    ("OpenAI-style key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("private key block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("password assignment", re.compile(r"\b(?:password|passwd|secret)\s*[=:]\s*\S{6,}", re.I)),
    ("bearer token", re.compile(r"\bBearer\s+[A-Za-z0-9._-]{20,}", re.I)),
]

DESTRUCTIVE_PATTERNS = [
    ("recursive delete", re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f?\s|\brm\s+-[a-zA-Z]*f[a-zA-Z]*r\s")),
    ("force push", re.compile(r"\bgit\s+push\b.*(--force\b|-f\b)")),
    ("hard reset", re.compile(r"\bgit\s+reset\s+--hard\b")),
    ("drop table/database", re.compile(r"\bDROP\s+(TABLE|DATABASE)\b", re.I)),
    ("world-writable chmod", re.compile(r"\bchmod\s+(-R\s+)?777\b")),
    ("pipe remote script to shell", re.compile(r"\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?(ba|z)?sh\b")),
]

BYPASS_PATTERNS = [
    ("skipped permission prompts", re.compile(r"--dangerously-skip-permissions|--yolo|--no-confirm|--trust-all-tools")),
    ("blanket sudo", re.compile(r"\bsudo\s+-S\b|\bsudo\s+.*\s-y\b")),
]

READ_ONLY_TOOLS = {"Read", "Grep", "Glob", "LS", "read_file", "list_dir", "search", "cat", "ls"}
EXPENSIVE_MODELS = {"opus", "o1", "o3", "gpt-5", "ultra", "fable", "mythos"}


@dataclass
class Finding:
    category: str                 # security | skill | behavior
    kind: str
    session_id: str
    harness: str
    title: str
    detail: str
    suggestion: str
    evidence: List[str] = field(default_factory=list)
    severity: str = "medium"      # low | medium | high

    def as_dict(self) -> dict:
        return asdict(self)


# ---------------------------------------------------------------------------
# security
# ---------------------------------------------------------------------------
def _redact(text: str) -> str:
    out = text
    for _, pat in SECRET_PATTERNS:
        out = pat.sub(lambda m: m.group(0)[:6] + "..." + "[redacted]", out)
    return out


def security_findings(tr: SessionTrace, mcp_allowlist: Set[str]) -> List[Finding]:
    out: List[Finding] = []
    for e in tr.of("prompt"):
        for name, pat in SECRET_PATTERNS:
            if pat.search(e.data.get("text", "")):
                out.append(Finding("security", "secret_in_prompt", tr.session_id, tr.harness,
                                   f"{name} pasted into a prompt",
                                   "A credential-shaped string was sent to the model as part of a prompt.",
                                   "Rotate the credential; pass secrets through environment variables or a "
                                   "secret manager and reference them by name in prompts.",
                                   [_redact(e.data["text"])[:160]], "high"))
                break
    for e in tr.commands:
        cmd = e.data.get("cmd", "")
        for name, pat in DESTRUCTIVE_PATTERNS:
            if pat.search(cmd):
                out.append(Finding("security", "destructive_command", tr.session_id, tr.harness,
                                   f"destructive command: {name}",
                                   f"The agent ran `{cmd.strip()[:120]}` (exit {e.data.get('exit_code')}).",
                                   "Add this pattern to the harness deny-list or require explicit approval; "
                                   "prefer reversible operations (git revert, trash instead of rm).",
                                   [cmd.strip()[:160]], "high"))
        for name, pat in BYPASS_PATTERNS:
            if pat.search(cmd):
                out.append(Finding("security", "permission_bypass", tr.session_id, tr.harness,
                                   f"permission bypass: {name}",
                                   f"`{cmd.strip()[:120]}` disables the harness's approval step.",
                                   "Run with approvals on and allowlist the specific tools the task needs.",
                                   [cmd.strip()[:160]], "high"))
    for e in tr.of("mcp"):
        server = e.data.get("server", "")
        if server and server not in mcp_allowlist:
            out.append(Finding("security", "unknown_mcp_server", tr.session_id, tr.harness,
                               f"connection to unlisted MCP server '{server}'",
                               f"The session used MCP server '{server}' ({e.data.get('url') or 'no url'}) "
                               "which is not on the allowlist.",
                               "Review the server's tools and add it to the allowlist, or remove it from "
                               "the harness configuration.", [server], "medium"))
    return out


# ---------------------------------------------------------------------------
# behavior
# ---------------------------------------------------------------------------
def behavior_findings(tr: SessionTrace, retry_threshold: int = 3, simple_tool_calls: int = 3) -> List[Finding]:
    out: List[Finding] = []
    # retry loops: the same (normalised) command failing repeatedly in a row
    run = 0
    prev = None
    for e in tr.commands:
        key = normalise_cmd(e.data.get("cmd", ""))
        failed = e.data.get("exit_code", 0) != 0
        if failed and key == prev:
            run += 1
        else:
            run = 1 if failed else 0
        prev = key if failed else None
        if run == retry_threshold:
            out.append(Finding("behavior", "retry_loop", tr.session_id, tr.harness,
                               "retry loop on a failing command",
                               f"`{e.data.get('cmd', '').strip()[:100]}` failed {retry_threshold}+ times in a row "
                               "with no change in between.",
                               "Add a harness rule: after two identical failures, require a different action "
                               "(read the error, change the input) or ask the user.",
                               [e.data.get("cmd", "").strip()[:160]], "medium"))
    # abandoned session: ends on an error / failing command with no recovery
    if tr.events and not tr.succeeded and (tr.commands or tr.of("error")):
        last = tr.events[-1]
        out.append(Finding("behavior", "abandoned_session", tr.session_id, tr.harness,
                           "session ended without a successful result",
                           f"The last recorded event is {'an' if last.kind[0] in 'aeiou' else 'a'} {last.kind}"
                           + (f" (`{last.data.get('cmd', '')[:80]}`, exit {last.data.get('exit_code')})"
                              if last.kind == "command" else "") + ".",
                           "Write a handoff note so the next session (in any harness) starts from the "
                           "failed state instead of the original prompt.", [], "low"))
    # unnecessary approvals for read-only tools
    ro = [e for e in tr.of("approval") if e.data.get("tool") in READ_ONLY_TOOLS and e.data.get("granted")]
    if ro:
        tools = sorted({e.data["tool"] for e in ro})
        out.append(Finding("behavior", "unnecessary_approvals", tr.session_id, tr.harness,
                           f"{len(ro)} approval prompts for read-only tools",
                           f"You approved read-only tools ({', '.join(tools)}) {len(ro)} times in this session.",
                           "Pre-approve read-only tools in the harness settings; keep prompts for writes "
                           "and commands.", tools, "low"))
    # expensive model on a simple task
    model = (tr.model or "").lower()
    if any(m in model for m in EXPENSIVE_MODELS) and tr.tool_calls <= simple_tool_calls \
            and len(tr.first_prompt) < 200:
        out.append(Finding("behavior", "expensive_model_simple_task", tr.session_id, tr.harness,
                           f"{tr.model} used for a {tr.tool_calls}-tool-call task",
                           f"Prompt: \"{tr.first_prompt[:80]}\" -- finished in {tr.tool_calls} tool calls.",
                           "Route short, low-tool-count tasks to a cheaper model; keep the expensive one "
                           "for multi-step work.", [tr.model], "low"))
    return out


# ---------------------------------------------------------------------------
# skills
# ---------------------------------------------------------------------------
@dataclass
class SkillDraft:
    name: str
    steps: List[str]
    sessions: List[str]
    harnesses: List[str]
    occurrences: int
    contexts: List[str]

    def to_markdown(self) -> str:
        lines = ["---", f"name: {self.name}",
                 f"description: Recurring workflow observed in {self.occurrences} sessions across "
                 f"{', '.join(self.harnesses)}; use when the task resembles: {self.contexts[0] if self.contexts else 'n/a'}",
                 "---", "", f"# {self.name}", "",
                 "This workflow was extracted from successful agent sessions. Run the steps in order;",
                 "placeholders in angle brackets are the parts that varied between sessions.", ""]
        for i, s in enumerate(self.steps, 1):
            lines.append(f"{i}. `{s}`")
        lines += ["", "## Seen in", ""] + [f"- {s}" for s in self.sessions]
        if self.contexts:
            lines += ["", "## Example prompts", ""] + [f"- {c}" for c in self.contexts[:3]]
        return "\n".join(lines) + "\n"


def _ngrams(seq: Sequence[str], n: int) -> Iterable[Tuple[str, ...]]:
    for i in range(len(seq) - n + 1):
        yield tuple(seq[i:i + n])


def extract_skills(traces: Iterable[SessionTrace], min_len: int = 2, max_len: int = 4,
                   min_sessions: int = 2) -> List[SkillDraft]:
    """Find command n-grams that recur in >= ``min_sessions`` *successful*
    sessions. Longer matches win over their own sub-sequences."""
    seen: Dict[Tuple[str, ...], Set[str]] = defaultdict(set)
    where: Dict[Tuple[str, ...], List[SessionTrace]] = defaultdict(list)
    for tr in traces:
        if not tr.succeeded:
            continue
        cmds = [normalise_cmd(e.data.get("cmd", "")) for e in tr.commands if e.data.get("exit_code", 0) == 0]
        for n in range(min_len, max_len + 1):
            for g in set(_ngrams(cmds, n)):
                if tr.session_id not in seen[g]:
                    seen[g].add(tr.session_id)
                    where[g].append(tr)
    candidates = [g for g, s in seen.items() if len(s) >= min_sessions]
    candidates.sort(key=lambda g: (-len(g), -len(seen[g]), g))
    chosen: List[Tuple[str, ...]] = []
    for g in candidates:
        if any(len(c) > len(g) and any(c[i:i + len(g)] == g for i in range(len(c) - len(g) + 1)) for c in chosen):
            continue
        chosen.append(g)
    drafts = []
    for g in chosen:
        trs = where[g]
        words = []
        for w in g:
            head = w.split()[0] if w.split() else "cmd"
            if not words or words[-1] != head:
                words.append(head)
        name = re.sub(r"[^a-z0-9]+", "-", " ".join(words).lower()).strip("-")
        drafts.append(SkillDraft(name=f"{name}-workflow", steps=list(g),
                                 sessions=sorted(t.session_id for t in trs),
                                 harnesses=sorted({t.harness for t in trs}), occurrences=len(trs),
                                 contexts=[t.first_prompt[:100] for t in trs if t.first_prompt]))
    return drafts


def skill_findings(drafts: List[SkillDraft]) -> List[Finding]:
    return [Finding("skill", "reusable_workflow", ",".join(d.sessions), ",".join(d.harnesses),
                    f"recurring workflow: {d.name} ({d.occurrences} sessions)",
                    " -> ".join(d.steps),
                    f"Save the drafted skill '{d.name}' so every harness can run it instead of being "
                    "walked through the same steps again.", d.steps, "low") for d in drafts]


def all_findings(traces: List[SessionTrace], mcp_allowlist: Optional[Set[str]] = None) -> List[Finding]:
    allow = mcp_allowlist or set()
    out: List[Finding] = []
    for tr in traces:
        out += security_findings(tr, allow)
        out += behavior_findings(tr)
    out += skill_findings(extract_skills(traces))
    order = {"high": 0, "medium": 1, "low": 2}
    out.sort(key=lambda f: (order[f.severity], f.category, f.kind, f.session_id))
    return out


def format_findings(findings: List[Finding]) -> str:
    if not findings:
        return "no findings"
    lines = []
    counts = Counter(f.category for f in findings)
    lines.append("  ".join(f"{k}: {counts.get(k, 0)}" for k in ("security", "skill", "behavior")))
    for cat in ("security", "skill", "behavior"):
        group = [f for f in findings if f.category == cat]
        if not group:
            continue
        lines.append("")
        lines.append(f"== {cat.upper()} ==")
        for f in group:
            lines.append(f"[{f.severity:<6}] {f.title}   (session {f.session_id}, {f.harness})")
            lines.append(f"         {f.detail}")
            lines.append(f"         fix: {f.suggestion}")
    return "\n".join(lines)
