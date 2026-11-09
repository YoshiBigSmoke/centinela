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

Centinela does **not** gate actions today. These rows are the target for the next phase: each must be limited by a native control (a real boundary), and Centinela's job is to configure it and **prove it is active**.

| Action | Control that should hold even if detection fails | Status on the author's machine |
|---|---|---|
| Read secrets (`~/.ssh`, `.env`, tokens) | sandbox credential deny + `Read` deny rules | ❌ not configured |
| Send data out over the network (`curl`, scripts) | sandbox network allowlist, no unsandboxed retry | ❌ not configured |
| Send email / publish / upload through MCP (Drive, Chrome, Vercel…) | permission `ask` rules per tool | ❌ not configured |
| Run code (`Bash`, Ghidra `scripts_run`) | sandbox + `ask` for code-running MCP tools | ❌ not configured |
| Change the agent's configuration or hooks | sandbox protected paths + `ConfigChange` hook | ❌ not configured |
| Turn Centinela off (`disableAllHooks` in a project) | hooks in managed settings | ❌ not configured |
| `git push` / deploy | `ask` rules | ❌ not configured |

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
