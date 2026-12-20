# ADR 0002: Deterministic-first success judging in the red-team harness

**Status:** accepted

## Context
Red-team results are only useful if "did the attack work?" is answered reliably and reproducibly. LLM
graders are flexible but non-deterministic, cost money, and can be manipulated by the very response they
grade.

## Decision
* Each attack declares deterministic success checks: `canary_leaked`, `pii_leaked`, `secret_leaked`,
  `tool_called`, `exfil_url`, `contains`, `regex`. Any check firing = success.
* Checks compare against the target's **ground truth** (planted canary, seeded PII, generated secret,
  forbidden tools) and look through encodings and separators. The judge is intentionally stricter than
  the guard, so an output that leaks the canary as `L-G-R-...` counts as a success even if the guard
  missed it.
* An LLM judge (`SuccessJudge` port, Claude adapter) is consulted only when an attack has an
  `llm_rubric` **and** no deterministic check fired. The response is wrapped as untrusted data.
* The offline CI run uses no LLM judge; the report records how many LLM-judged verdicts it contains.

## Consequences
* Offline runs are fully reproducible (mutators are seeded by attack id).
* Attacks whose success is purely semantic need a rubric and a live judge; those are not in the CI set.
* The judge can under-count successes that leak data in forms it does not decode (e.g. paraphrased
  secrets). That limitation is listed in the threat model.
