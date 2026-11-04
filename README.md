# Agent Trace Findings

A local-first memory layer for AI coding agents. It captures session traces from several agent harnesses, normalises them into one event stream, and turns what the agents actually did into three kinds of output: **findings** (security, skill, behavior), **reusable skills** drafted from recurring successful workflows, and **handoff notes** for resuming a task in a different harness. A feedback loop scores saved skills against later traces and retires the ones that have stopped working.

Coding agents write good code but do not learn from experience: a session that spends half an hour finding a fix leaves nothing behind, and the next session, or the next tool, makes the same mistakes. Every session produces useful knowledge: debugging breakthroughs, failed approaches, architectural decisions, patterns specific to one codebase. This project keeps it.

The loop:

```
run agents -> capture traces -> generate findings -> reuse skills -> improve -> repeat
```

Inspired by the open-source [Beacon](https://github.com/Asymptote-Labs/agent-beacon) project; this is a small, dependency-free Python reimplementation of the idea, not a client for it.

## How it works

```mermaid
flowchart LR
    CC[claude-code JSONL] --> AD[adapters: normalise to Event stream]
    CU[cursor JSON] --> AD
    CX[codex JSONL] --> AD
    AD --> ST[(store: traces.jsonl)]
    ST --> SEC[security rules<br/>secrets, destructive cmds,<br/>bypasses, unknown MCP]
    ST --> BEH[behavior rules<br/>retry loops, abandoned,<br/>approvals, expensive model]
    ST --> SK[skill extraction<br/>recurring successful<br/>command n-grams]
    SK --> SKILLS[(skills/*/SKILL.md<br/>+ skills.json)]
    ST --> HO[handoff note<br/>goal, failed approaches,<br/>current state]
    LATER[later traces] --> FB[feedback: did the skill still work?]
    FB --> SKILLS
    SKILLS -.loaded by next session in any harness.-> CC
```

**Adapters** (`tracefindings/adapters.py`) parse three deliberately different log shapes (one message per line, one JSON document, an event stream) into `SessionTrace` objects whose events are `prompt`, `response`, `command`, `file_edit`, `approval`, `mcp`, `model` or `error`. Adding a harness is one parse function.

**Findings** (`tracefindings/findings.py`):

| Category | Rule | What it catches |
|---|---|---|
| security | `secret_in_prompt` | AWS/OpenAI/GitHub-style keys, private key blocks, password assignments, bearer tokens pasted into prompts (evidence is redacted) |
| security | `destructive_command` | `rm -rf`, `git push --force`, `git reset --hard`, `DROP TABLE`, `chmod 777`, `curl ... \| sh` |
| security | `permission_bypass` | `--dangerously-skip-permissions`, `--yolo`, blanket `sudo` |
| security | `unknown_mcp_server` | MCP servers not on your allowlist |
| skill | `reusable_workflow` | a command sequence that recurs in two or more *successful* sessions, across harnesses |
| behavior | `retry_loop` | the same command failing three or more times in a row with nothing changed |
| behavior | `abandoned_session` | a session that ends on a failing command or error |
| behavior | `unnecessary_approvals` | approval prompts you answered for read-only tools |
| behavior | `expensive_model_simple_task` | an expensive model finishing a short prompt in a couple of tool calls |

Each finding names the session and harness it came from, shows the evidence, and suggests a fix.

**Skills** (`findings.extract_skills`, `store.save_drafts`): command n-grams (2 to 4 steps, arguments normalised so `git commit -m "fix tax"` and `git commit -m 'fix pricing'` line up) that appear in at least two successful sessions become a draft `SKILL.md` with the steps, the sessions it was seen in, and example prompts. Longer matches suppress their own sub-sequences.

**Feedback** (`store.apply_feedback`): every later trace that runs a skill's steps is scored. One failure moves the skill to `review`; two consecutive failures retire it; a later success restores it. Retired skills are never resurrected by re-drafting, so stale knowledge stops reaching the next agent.

**Handoff** (`tracefindings/handoff.py`): a Markdown note with the goal (secrets redacted), files touched, approaches that failed and must not be retried unchanged, commands that worked, the current state, and the active skills, so you can switch tools after a rate limit without re-explaining the repo.

## Run

```bash
python -m tracefindings loop                       # ingest -> skills -> findings -> feedback on the examples
python -m tracefindings ingest examples/traces/batch1/*
python -m tracefindings findings --allow github,filesystem
python -m tracefindings skills
python -m tracefindings feedback examples/traces/batch2/*
python -m tracefindings handoff codex-003
python -m unittest discover -s tests -v
```

State lives in `.tracefindings/` (override with `--store`): `traces.jsonl`, `skills/<name>/SKILL.md`, `skills.json`, `handoffs/`. Nothing leaves the machine.

Example `loop` output (abridged):

```
### findings
security: 5  skill: 1  behavior: 4

== SECURITY ==
[high  ] destructive command: force push   (session codex-003, codex)
[high  ] permission bypass: skipped permission prompts   (session cc-004, claude-code)
[high  ] AWS access key pasted into a prompt   (session codex-003, codex)
[medium] connection to unlisted MCP server 'linear'   (session cursor-002, cursor)

== SKILL ==
[low   ] recurring workflow: pytest-git-workflow (3 sessions)   (cc-001,codex-005,cursor-002)
         pytest tests/ -x -> git add -A -> git commit -m <str>

== BEHAVIOR ==
[medium] retry loop on a failing command   (session codex-003, codex)
[low   ] claude-opus-4 used for a 2-tool-call task   (session cc-004, claude-code)
[low   ] 3 approval prompts for read-only tools   (session cc-001, claude-code)

### feedback from batch 2 (later sessions)
skill 'pytest-git-workflow' needs review: failed in session codex-007
retired skill 'pytest-git-workflow': its last 2 uses all failed (latest: cursor-006)
```

The skill was learned from three sessions in three different harnesses; two later sessions ran the same steps and failed at the commit (a pre-commit hook had been added), so the loop retired it instead of handing a broken workflow to the next agent.

## Code map

| File | Responsibility |
|---|---|
| `tracefindings/events.py` | `Event`, `SessionTrace` (views such as `commands`, `succeeded`, `tool_calls`), JSON round-trip and `normalise_cmd`. |
| `tracefindings/adapters.py` | `parse_claude_code`, `parse_cursor`, `parse_codex`, format detection and the `ADAPTERS` registry. |
| `tracefindings/findings.py` | Security, behavior and skill rules; `Finding`, `SkillDraft` (renders `SKILL.md`), `extract_skills`, `all_findings`, `format_findings`. |
| `tracefindings/store.py` | Local store for traces, skill records with status/history, draft saving that respects retirement, and `apply_feedback`. |
| `tracefindings/handoff.py` | `build_handoff` Markdown generator with redaction. |
| `tracefindings/__main__.py` | CLI: `ingest`, `findings`, `skills`, `feedback`, `handoff`, `loop`. |
| `examples/traces/batch1/` | Five sessions across the three formats, crafted to trigger every rule and share one workflow. |
| `examples/traces/batch2/` | Two later sessions in which that workflow fails. |
| `tests/test_tracefindings.py` | Adapter detection and pairing, normalisation, every rule, redaction, skill extraction and suppression, idempotent ingest, review/retire/restore feedback, handoff content. |

## Limits

- The trace formats are simplified stand-ins; point the adapters at your harness's real log schema.
- Rules are regular expressions and simple counters, not a classifier; tune the pattern lists and thresholds in `findings.py` (`SECRET_PATTERNS`, `DESTRUCTIVE_PATTERNS`, `EXPENSIVE_MODELS`, retry threshold).
- Skills are command sequences only; file edits and prompts are recorded as context but not turned into steps.
- There is no hosted component: no cross-machine search, no team sharing beyond copying the store directory.

## References

- [Beacon (agent-beacon)](https://github.com/Asymptote-Labs/agent-beacon), the open-source cross-harness memory layer this project is modelled on
- [Agent Skills format](https://github.com/anthropics/skills), the `SKILL.md` layout the drafts follow
