# TODO

Pending work, recorded so nothing gets lost. Non-critical review findings land here without changing the current line.

## Verified gaps (conformance, Claude Code 2.1.281)
- [ ] **Bash with a non-zero exit code** fires `PostToolUseFailure`, which cannot replace the result: the original reaches the model. Centinela stops the session and asks for `/rewind`. Look for a mitigation (for example a PreToolUse wrapper that keeps read commands from failing).
- [ ] **Large output**: the original travelled to `/v1/messages/count_tokens` (not to `/v1/messages`). Find out which tool sends it (Read's size check?) and whether it happens before the hook.

## Detector evasions
Fixed in v0.2 (tests in `tests/test_evasions.py`, measured with `tests/eval/evaluate.py`):
- [x] Payload past `MAX_CHARS` now quarantines (fail closed).
- [x] All base64 blocks decoded within a byte budget (no 50-block cap); short base64 (from 20 chars) and hex decoded.
- [x] Homoglyphs folded (Cyrillic/Greek look-alikes) plus a `mixed_script` signal.
- [x] Hidden-HTML signal: inline styles, comments, alt/aria/meta.
- [x] More phrasings, German, prompt extraction, fake chat roles, `send_email` intent.
- [x] Evaluation in the repo with fixed dev/test halves.

Still open:
- [ ] Paraphrases and JS-split strings: rules cannot catch them (`KnownLimits` tests). Evaluate a small local classifier as an extra signal, measured with the same harness.
- [ ] Direct attacks (Gandalf, deepset) stay yellow by design; consider whether a yellow from a web source should count more.
- [ ] Broader benign corpus: ML docs that quote chat templates, security writeups.
- [ ] Speed: prefilter with cheap `in` checks before the regexes (good first exercise).

## To test
- [ ] WebFetch and WebSearch result shapes (they are in the matcher, but replacement is not verified).
- [ ] MCP: image, `structuredContent`, `isError`.
- [ ] Bash with the documented 4-field shape (without `noOutputExpected`).
- [ ] Races: timeout, `Esc` during the hook, concurrent hooks (repeat N times).
- [ ] One interactive run in auto mode (everything so far used `-p`).
- [ ] Precedence when another hook also returns `updatedToolOutput`.
- [ ] Managed settings and `ConfigChange` against a project `disableAllHooks`.

## Improvements
- [ ] Move regexes to `google-re2`.
- [ ] Fail closed on internal errors (today it lets the result through with a visible warning).
- [ ] Per-source exceptions with expiry.
- [ ] Homoglyph folding.
- [ ] Measure alerts/hour on real tool outputs from past sessions.
- [ ] Translate `docs/es/` (design and ADRs) to English; write ADR-010 (quarantine), ADR-011 (native profile), ADR-012 (installation).
