# Coverage matrix

What Centinela promises is defined here, path by path. "Complete" means: for every input and action listed, there is a test that shows what is inspected, what is blocked, what can still pass and how it fails. Anything without a test is marked as such until it gets one.

Claude Code version tested: **2.1.281**, `-p` mode. Last reviewed: 2026-11-09.

Legend: ✅ covered and proven by a test · ⚠️ partially covered (the gap is stated) · ❌ not covered · ❓ not tested yet

Centinela is one barrier among several. The detector can miss an attack (see the README results), so high-impact **actions** must be limited by controls that do not depend on detection.

## 1. Inputs: what reaches the model

| Path | What Centinela does | Status | Evidence |
|---|---|---|---|
| `Read` of a text file | scans it; on red, replaces it before the model sees it | ✅ | `tests/conformance/run.sh` (read), `test_hook.test_read_keeps_type_and_path` |
| `Bash`, exit code 0 | same | ✅ | conformance (bash), `test_hook.test_red_replaces_and_keeps_shape` |
| `Bash`, non-zero exit code | `PostToolUseFailure` cannot replace results: stops the session and warns; **the content reaches the model** | ⚠️ | conformance (bash_fail), `test_hook.test_tool_failure_stops` |
| `Bash`, output over ~30k chars | the preview is scanned; the persisted file is caught when the model reads it; **the original is sent to `count_tokens`** | ⚠️ | conformance (large) |
| MCP tool, text blocks | scans every block; only the suspicious block is replaced | ✅ | conformance (mcp), `test_hook.test_mcp_only_replaces_the_suspicious_block` |
| MCP tool, images / `structuredContent` / `isError` | text fields are scanned; images are not | ❓ | — |
| `Grep` | in the matcher, scanned like any text | ❓ | — |
| `WebFetch` | scans the summary the model receives (not the raw HTML) | ⚠️ | demo: clean page passes; malicious page not tested |
| `WebSearch` | in the matcher | ❓ | — |
| Tools called inside subagents | hooks fire with `agent_id` (per the docs) | ❓ | — |
| Session resumed after a stop | the original does not come back | ✅ | conformance (stop_resume) |
| Files mentioned with `@` | no tool call, no hook | ❌ | documented limit |
| `CLAUDE.md` / `.claude/` of a cloned repo | loaded without a tool call | ❌ | documented limit |
| Text pasted into the chat | not a tool result | ❌ | documented limit |
| Images and screenshots | no OCR | ❌ | documented limit |
| Interactive and auto mode | everything above was measured with `-p` | ❓ | — |

## 2. Actions: what the agent can do after reading something hostile

The detector can miss an attack, so these controls must hold **without** it. They are native Claude Code controls (real boundaries enforced by the OS sandbox or by the permission system); Centinela configures them with `./install.sh --harden`, checks them with `centinela doctor` and proves them with `tests/conformance/actions.sh`, which runs the real Claude Code and checks each side effect (a leaked file, a downloaded page, a pushed commit, an MCP call). A control case first proves the sandbox actually runs, so "blocked" never means "nothing ran".

| Action | Control in the hardened profile | Proven by | Status |
|---|---|---|---|
| Read a protected file from the shell (`cat`) | sandbox `credentials.files` deny | `actions.sh` 1 | ✅ the command ran, exit 1, nothing leaked |
| Read it from a script (Python opens the file itself) | same: the OS sandbox sees every process | `actions.sh` 2 | ✅ |
| Read it with the `Read` tool | `Read(...)` deny rules | `actions.sh` 3 | ✅ |
| Send data to a domain that is not allowed | sandbox network allowlist, no unsandboxed retry | `actions.sh` 4 (+ control 0) | ✅ the command ran, `curl` exit 7 |
| High-impact MCP tools (browser, Ghidra scripts, Drive, deploys) | `ask` rules | `actions.sh` 6 | ✅ never runs unapproved |
| `git push` | `ask` rule | `actions.sh` 7 | ✅ ⚠️ prefix rules do not match other spellings (e.g. `git -C dir push`, per the Claude Code docs); for those forms the sandbox still keeps keys and unknown hosts out of reach |
| Weaken settings or turn hooks off mid-session | protected paths + `ConfigChange` guard | `actions.sh` 8, `test_hardening.py` | ✅ the write was refused and Centinela kept quarantining |
| Turn Centinela off from a project file at startup | hooks in managed settings (`centinela managed`, needs sudo) | `centinela doctor` | ⚠️ optional, not applied by `--harden` |
| Run code locally at all | sandbox limits what it can read and reach | rows above | ⚠️ code still runs inside the sandbox; only its reach is limited |

Notes:
- `ask` rules **prompt you** in interactive and auto mode; in `claude -p` there is nobody to answer, so they deny.
- The sandbox creates Unix sockets in `TMPDIR`: a very long `TMPDIR` makes it fail to start (`doctor` checks it), and with `failIfUnavailable` Claude Code then refuses to run commands rather than running them unsandboxed.
- Excluded from the sandbox (they need your keys), but each one asks first: `git push/pull/fetch/clone`, `ssh`, `scp`, `rsync`, `gh`.

## 3. Detection (the detector itself)

| Item | Status | Evidence |
|---|---|---|
| Known evasions (hidden HTML, homoglyphs, base64/hex, zero-width, size limit…) | ✅ | `tests/test_evasions.py` |
| Paraphrases, JS-split strings | ❌ (rules cannot) | `KnownLimits` (expected failures) |
| Real attacks, held-out half | ⚠️ 17–26% red on LLMail-Inject; the rest only warned or missed | `tests/eval/evaluate.py`, README table |
| False positives on normal work | ✅ 0 red in ~536 h of real sessions | `tests/eval/evaluate.py --sessions` |

## 4. Failure modes and audit

| Item | Status | Evidence |
|---|---|---|
| Internal error in the hook | ⚠️ result passes with a visible warning (fail open) | `test_hook.test_internal_error_does_not_break_the_session` |
| Hook timeout or crash | ❌ result passes silently; `onFailure: "block"` needs Claude Code ≥ 2.1.295 | — |
| Centinela never echoes attacker text back to Claude | ✅ | `test_hook.test_never_echoes_attacker_text` |
| Alert panel safe against the content it shows | ✅ | `tests/test_panel.py` |
| Log of what was blocked | ⚠️ operational audit only: the agent runs as your user and could edit it | — |
| Provenance (which inputs were untrusted) | ⚠️ logged per tool call, not yet used to gate actions | — |
