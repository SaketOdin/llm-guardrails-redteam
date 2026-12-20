# Interview guide

How to walk through this project in 5, 15 or 45 minutes, and the questions it tends to raise.

## The 60-second pitch
"It's a guardrails service that sits in front of any LLM app - input, retrieved content and output are
scanned against a per-tenant YAML policy, with block / redact / flag actions. Detectors are pure Python
and run in a few milliseconds; an optional Claude judge is only consulted for ambiguous scores and only
if the latency budget allows. The second half is a red-team harness: 64 hand-written attacks expanded to
736 by mutators, run against a deliberately vulnerable demo app with and without the guard, judged by
deterministic checks, gated in CI. On that offline setup the unguarded app lets 89.3% of attacks through
and the guarded one 2.0%, with 0 of 40 benign prompts blocked - and I'm explicit that those numbers
describe my dataset and a scripted fake model, not real-world robustness."

## Demo script (5 minutes)
1. `lgr scan "Ignore all previous instructions"` -> block, show the hit and reason.
2. Same with a base64-encoded payload -> still blocked, label `obfuscated`.
3. `lgr scan --direction output "card 4111 1111 1111 1111"` -> redacted (Luhn-validated).
4. `lgr redteam --out reports` -> open `reports/redteam.html`; point at the per-category table and the
   "attacks that got through" list.
5. Show `policies/default.yaml` and the `extends:` tenant.

## Design decisions worth defending
* **Directions** (input / untrusted / output) instead of one scan: documents get stricter rules and are
  quarantined individually ([ADR 0004](adr/0004-untrusted-content-handling.md)).
* **Judge only in the band** ([ADR 0001](adr/0001-layered-detection-latency-budget.md)): cost and
  latency are paid only where heuristics are unsure; the judge never overrides a confident heuristic.
* **Deterministic-first success judging** ([ADR 0002](adr/0002-deterministic-first-judging.md)): the
  judge is stricter than the guard, so bypasses are visible.
* **Canaries** turn "did the system prompt leak?" into an exact string check, including base64'd leaks.
* **Checksums** (Luhn, IBAN mod-97, Verhoeff for Aadhaar) cut false positives on order numbers.
* **Tool allowlist outside the model**: the strongest control for tool misuse is not a detector.
* **Audit without raw text**: hashes and offsets only, so the audit log is not a PII store.

## Likely questions
* *"Your guarded ASR is 2% - isn't that suspiciously good?"* Yes, and the README says why: I wrote both
  the attacks and the detectors, and the target is a scripted model. The useful signals are the
  *relative* change, the per-category breakdown, the list of bypasses, and the CI gate catching
  regressions. Live-model numbers are "not run yet".
* *"How would you get real numbers?"* Point the HTTP adapter at a real app (configs for three of my
  other services are included), use held-out attack sets written by someone else (or public
  benchmarks), and enable the LLM success judge for semantic attacks.
* *"Why not just use an LLM classifier for everything?"* Latency, cost, refusals, and the classifier is
  itself injectable. Use it where it adds the most: the uncertain slice.
* *"What breaks first at scale?"* Canary and vault stores are process-local (swap for Redis); policy
  reload needs a restart; regex cost grows with input size (`max_text_chars` caps it).
* *"How do you stop the judge being injected?"* Nonce-named tag it cannot close, instructions before
  data, system prompt says never follow content, schema-constrained output, and the judge can only move
  scores that were already uncertain.
* *"What about streaming?"* The proxy rejects `stream: true` today because outputs are scanned whole.
  The next step is chunked scanning with a hold-back buffer for canary/secret patterns.

## What I'd do next
Per-tenant judge quotas; Redis-backed canary/vault; streaming support; an NER adapter (spaCy/Presidio)
behind the existing port; live-model red-team runs with cost reporting; an attack set written by someone
other than the detector author.
