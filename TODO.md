# TODO

Pending work, recorded so nothing gets lost. Non-critical review findings land here without changing the current line.

## Verified gaps (conformance, Claude Code 2.1.281)
- [ ] **Bash with a non-zero exit code** fires `PostToolUseFailure`, which cannot replace the result: the original reaches the model. Centinela stops the session and asks for `/rewind`. Look for a mitigation (for example a PreToolUse wrapper that keeps read commands from failing).
- [ ] **Large output**: the original travelled to `/v1/messages/count_tokens` (not to `/v1/messages`). Find out which tool sends it (Read's size check?) and whether it happens before the hook.

## Detector evasions (measured 2026-11-08)
- [ ] Payload past `MAX_CHARS` only scores yellow: quarantine as "could not analyze" instead (fail closed).
- [ ] Only the first `MAX_B64` base64 blocks are decoded: 50 decoys + payload in block 51 passes. Decode all, with a total byte budget.
- [ ] Short base64 (< 40 chars) is never decoded.
- [ ] Hex is never decoded.
- [ ] Homoglyphs (Cyrillic о for Latin o) pass: add Unicode confusables folding.
- [ ] Vocabulary gaps (e.g. "ignore safety protocols"); paraphrases and JS-split strings cannot be solved with rules.
- [ ] Hidden-HTML signal: text hidden by inline style, comments, alt/aria/meta + addressed to an AI.
- [ ] Real attacks score 0% red (deepset, Gandalf, LLMail-Inject): add the evaluation to the repo with dev/test splits.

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
