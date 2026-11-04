import glob
import os
import shutil
import tempfile
import unittest

from tracefindings.adapters import detect_format, parse
from tracefindings.events import Event, SessionTrace, normalise_cmd
from tracefindings.findings import all_findings, behavior_findings, extract_skills, security_findings
from tracefindings.handoff import build_handoff
from tracefindings.store import Store

EX = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "examples", "traces")


def load(batch):
    out = []
    for path in sorted(glob.glob(os.path.join(EX, batch, "*"))):
        with open(path, encoding="utf-8") as f:
            out.append(parse(f.read()))
    return out


class TestAdapters(unittest.TestCase):
    def test_every_example_is_detected_and_normalised(self):
        for path in sorted(glob.glob(os.path.join(EX, "*", "*"))):
            with open(path, encoding="utf-8") as f:
                text = f.read()
            fmt = detect_format(text)
            tr = parse(text)
            self.assertEqual(tr.harness, fmt)
            self.assertTrue(tr.session_id)
            self.assertTrue(all(e.kind in {"prompt", "response", "command", "file_edit", "approval",
                                           "mcp", "model", "error"} for e in tr.events), path)

    def test_claude_code_pairs_tool_use_with_results(self):
        tr = next(t for t in load("batch1") if t.session_id == "cc-001")
        cmds = [e.data["cmd"] for e in tr.commands]
        self.assertEqual(cmds, ["pytest tests/ -x", "pytest tests/ -x", "git add -A",
                                'git commit -m "fix double discount in apply_discount"'])
        self.assertEqual([e.data["exit_code"] for e in tr.commands], [1, 0, 0, 0])
        self.assertEqual(len(tr.of("approval")), 3)
        self.assertTrue(tr.succeeded)

    def test_round_trip_through_json(self):
        tr = load("batch1")[0]
        again = SessionTrace.from_json(tr.to_json())
        self.assertEqual(again, tr)

    def test_normalise_cmd_collapses_variable_parts(self):
        self.assertEqual(normalise_cmd('git commit -m "fix tax"'), normalise_cmd("git commit -m 'fix pricing'"))
        self.assertEqual(normalise_cmd("git checkout 3f2a9c1deadbeef"), "git checkout <hash>")
        self.assertEqual(normalise_cmd("cat /etc/hosts 42"), "cat <path> <n>")


class TestFindings(unittest.TestCase):
    def setUp(self):
        self.traces = load("batch1")
        self.by = {t.session_id: t for t in self.traces}

    def test_security_findings_cover_each_rule(self):
        kinds = {(f.kind, f.session_id) for t in self.traces for f in security_findings(t, {"github"})}
        self.assertIn(("secret_in_prompt", "codex-003"), kinds)
        self.assertIn(("destructive_command", "codex-003"), kinds)
        self.assertIn(("permission_bypass", "cc-004"), kinds)
        self.assertIn(("unknown_mcp_server", "cursor-002"), kinds)
        allowed = security_findings(self.by["cursor-002"], {"linear"})
        self.assertFalse(any(f.kind == "unknown_mcp_server" for f in allowed))

    def test_secret_evidence_is_redacted(self):
        f = next(f for f in security_findings(self.by["codex-003"], set()) if f.kind == "secret_in_prompt")
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", f.evidence[0])
        self.assertIn("[redacted]", f.evidence[0])

    def test_behavior_findings(self):
        kinds = {(f.kind, f.session_id) for t in self.traces for f in behavior_findings(t)}
        self.assertIn(("retry_loop", "codex-003"), kinds)
        self.assertIn(("abandoned_session", "codex-003"), kinds)
        self.assertIn(("unnecessary_approvals", "cc-001"), kinds)
        self.assertIn(("expensive_model_simple_task", "cc-004"), kinds)
        self.assertNotIn(("abandoned_session", "cc-001"), kinds)
        self.assertNotIn(("expensive_model_simple_task", "cc-001"), kinds)

    def test_skill_extraction_finds_the_shared_workflow_once(self):
        drafts = extract_skills(self.traces)
        self.assertEqual(len(drafts), 1)
        d = drafts[0]
        self.assertEqual(d.steps, ["pytest tests/ -x", "git add -A", "git commit -m <str>"])
        self.assertEqual(d.sessions, ["cc-001", "codex-005", "cursor-002"])
        self.assertEqual(d.harnesses, ["claude-code", "codex", "cursor"])
        self.assertIn("1. `pytest tests/ -x`", d.to_markdown())

    def test_failed_sessions_do_not_contribute_skills(self):
        drafts = extract_skills([self.by["codex-003"], self.by["codex-003"]])
        self.assertEqual(drafts, [])

    def test_all_findings_sorted_by_severity(self):
        fs = all_findings(self.traces, {"github"})
        sev = [f.severity for f in fs]
        order = {"high": 0, "medium": 1, "low": 2}
        self.assertEqual(sev, sorted(sev, key=order.get))
        self.assertEqual({f.category for f in fs}, {"security", "skill", "behavior"})


class TestStoreAndFeedback(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="tf-")
        self.store = Store(self.root)

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def test_ingest_is_idempotent(self):
        b1 = load("batch1")
        self.assertEqual(self.store.add_traces(b1), 5)
        self.assertEqual(self.store.add_traces(b1), 0)
        self.assertEqual(len(self.store.traces()), 5)

    def test_feedback_reviews_then_retires_a_stale_skill(self):
        self.store.add_traces(load("batch1"))
        paths = self.store.save_drafts(extract_skills(self.store.traces()))
        self.assertEqual(len(paths), 1)
        self.assertTrue(paths[0].endswith(os.path.join("pytest-git-workflow", "SKILL.md")))
        rec = self.store.skills()["pytest-git-workflow"]
        self.assertEqual((rec.status, rec.successes), ("active", 3))
        b2 = sorted(load("batch2"), key=lambda t: t.session_id)
        notes = self.store.apply_feedback(b2[:1])
        self.assertEqual(self.store.skills()["pytest-git-workflow"].status, "review")
        self.assertTrue(any("needs review" in n for n in notes))
        notes = self.store.apply_feedback(b2[1:])
        self.assertEqual(self.store.skills()["pytest-git-workflow"].status, "retired")
        self.assertTrue(any("retired" in n for n in notes))
        # a retired skill is not resurrected by re-drafting
        self.store.save_drafts(extract_skills(self.store.traces()))
        self.assertEqual(self.store.skills()["pytest-git-workflow"].status, "retired")
        self.assertEqual(self.store.active_skills(), [])

    def test_successful_later_use_restores_a_reviewed_skill(self):
        self.store.add_traces(load("batch1"))
        self.store.save_drafts(extract_skills(self.store.traces()))
        bad = next(t for t in load("batch2") if t.session_id == "codex-007")
        self.store.apply_feedback([bad])
        good = SessionTrace("later-1", "cursor", events=[
            Event("command", 1, {"cmd": "pytest tests/ -x", "exit_code": 0}),
            Event("command", 2, {"cmd": "git add -A", "exit_code": 0}),
            Event("command", 3, {"cmd": 'git commit -m "ok"', "exit_code": 0})])
        notes = self.store.apply_feedback([good])
        self.assertEqual(self.store.skills()["pytest-git-workflow"].status, "active")
        self.assertTrue(any("back to active" in n for n in notes))


class TestHandoff(unittest.TestCase):
    def test_handoff_lists_failures_redacts_secrets_and_is_written(self):
        tr = next(t for t in load("batch1") if t.session_id == "codex-003")
        text = build_handoff(tr, [])
        self.assertIn("NOT finished", text)
        self.assertIn("`npm test` -> exit 1", text)
        self.assertIn("./deploy.sh staging", text)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", text)
        self.assertNotIn("wJalrXUtnFEMI", text)
        root = tempfile.mkdtemp(prefix="tf-")
        try:
            path = Store(root).write_handoff(tr.session_id, text)
            self.assertTrue(os.path.exists(path))
        finally:
            shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
