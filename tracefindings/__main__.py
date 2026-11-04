"""CLI: ``python -m tracefindings ingest|findings|skills|feedback|handoff|loop``."""
from __future__ import annotations

import argparse
import glob
import json
import os
import sys
from typing import List

from .adapters import parse
from .events import SessionTrace
from .findings import all_findings, extract_skills, format_findings
from .handoff import build_handoff
from .store import Store

DEFAULT_ALLOWLIST = {"github", "filesystem", "postgres"}


def _read_trace_files(paths: List[str]) -> List[SessionTrace]:
    traces = []
    for pattern in paths:
        for path in sorted(glob.glob(pattern)) or [pattern]:
            with open(path, encoding="utf-8") as f:
                traces.append(parse(f.read()))
    return traces


def cmd_ingest(a) -> int:
    store = Store(a.store)
    traces = _read_trace_files(a.paths)
    n = store.add_traces(traces)
    for t in traces:
        print(f"{t.session_id:<16}{t.harness:<13}{t.model:<22}events={len(t.events):<4}"
              f"{'ok' if t.succeeded else 'unfinished'}")
    print(f"ingested {n} new session(s) into {store.traces_path}")
    return 0


def cmd_findings(a) -> int:
    store = Store(a.store)
    traces = store.traces()
    allow = set(a.allow.split(",")) if a.allow else DEFAULT_ALLOWLIST
    findings = all_findings(traces, allow)
    if a.json:
        json.dump([f.as_dict() for f in findings], sys.stdout, indent=1)
        print()
    else:
        print(format_findings(findings))
    return 0


def cmd_skills(a) -> int:
    store = Store(a.store)
    drafts = extract_skills(store.traces(), min_sessions=a.min_sessions)
    written = store.save_drafts(drafts)
    for p in written:
        print(f"drafted {p}")
    for rec in store.skills().values():
        print(f"{rec.name:<36}{rec.status:<9}ok={rec.successes} fail={rec.failures} steps={len(rec.steps)}")
    return 0


def cmd_feedback(a) -> int:
    store = Store(a.store)
    traces = _read_trace_files(a.paths) if a.paths else store.traces()
    if a.paths:
        store.add_traces(traces)
    notes = store.apply_feedback(traces, retire_after=a.retire_after)
    print("\n".join(notes) if notes else "no skill status changes")
    for rec in store.skills().values():
        print(f"{rec.name:<36}{rec.status:<9}ok={rec.successes} fail={rec.failures}")
    return 0


def cmd_handoff(a) -> int:
    store = Store(a.store)
    tr = next((t for t in store.traces() if t.session_id == a.session), None)
    if tr is None:
        print(f"session {a.session} not found; ingest it first", file=sys.stderr)
        return 1
    text = build_handoff(tr, list(store.skills().values()))
    path = store.write_handoff(tr.session_id, text)
    print(text)
    print(f"(written to {path})")
    return 0


def cmd_loop(a) -> int:
    """Run the whole loop once on the example traces: ingest the first batch,
    draft skills, print findings, then feed the second batch back."""
    ex = a.examples
    first = sorted(glob.glob(os.path.join(ex, "batch1", "*")))
    second = sorted(glob.glob(os.path.join(ex, "batch2", "*")))
    a.paths = first
    print("### ingest batch 1")
    cmd_ingest(a)
    print("\n### skills drafted from batch 1")
    a.min_sessions = 2
    cmd_skills(a)
    print("\n### findings")
    a.allow, a.json = "", False
    cmd_findings(a)
    print("\n### feedback from batch 2 (later sessions)")
    a.paths, a.retire_after = second, 2
    cmd_feedback(a)
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="tracefindings")
    p.add_argument("--store", default=".tracefindings", help="local store directory")
    sub = p.add_subparsers(dest="cmd")
    i = sub.add_parser("ingest", help="normalise trace files into the store")
    i.add_argument("paths", nargs="+")
    i.set_defaults(fn=cmd_ingest)
    f = sub.add_parser("findings", help="security / skill / behavior findings")
    f.add_argument("--allow", default="", help="comma-separated MCP server allowlist")
    f.add_argument("--json", action="store_true")
    f.set_defaults(fn=cmd_findings)
    s = sub.add_parser("skills", help="draft SKILL.md files from recurring successful workflows")
    s.add_argument("--min-sessions", type=int, default=2)
    s.set_defaults(fn=cmd_skills)
    b = sub.add_parser("feedback", help="score saved skills against later traces; retire stale ones")
    b.add_argument("paths", nargs="*")
    b.add_argument("--retire-after", type=int, default=2)
    b.set_defaults(fn=cmd_feedback)
    h = sub.add_parser("handoff", help="write a handoff note for switching harness")
    h.add_argument("session")
    h.set_defaults(fn=cmd_handoff)
    l = sub.add_parser("loop", help="run ingest -> skills -> findings -> feedback on the examples")
    l.add_argument("--examples", default=os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                                      "examples", "traces"))
    l.set_defaults(fn=cmd_loop)
    a = p.parse_args(argv)
    if not a.cmd:
        p.print_help()
        return 1
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
