# ADR 0001: Layered detection with a latency budget

**Status:** accepted

## Context
A guard sits on the hot path of every LLM call. If it adds hundreds of milliseconds, teams turn it off.
LLM-based classifiers are the most accurate option for ambiguous prompt injection, but they cost money,
add a network round trip, can refuse, and are themselves exposed to the content they classify.

## Decision
* Run cheap deterministic detectors first (canary, secrets, PII, links, topics, injection patterns). They
  are pure Python, side-effect free and always run - skipping them under load would mean failing open.
* Consult the optional LLM judge **only** when the injection score falls inside a per-app uncertainty band
  (default `[0.35, 0.7)`) **and** the app's `latency_budget_ms` has not been spent.
* Record `budget_exceeded`, `judge_invoked` and skipped stages on every decision; export
  `lgr_latency_budget_exceeded_total` and per-detector histograms.
* If the judge gives no verdict (refusal, truncation, error) the policy chooses: keep the heuristic score
  (default) or fail closed (`on_no_verdict: block`).

## Consequences
* Typical scans finish in single-digit milliseconds; the judge cost is paid only for the uncertain slice.
* Scores near the band edges are the most fragile; the band is per app so teams can tune it.
* The budget is a soft bound on the judge, not a hard SLA on the whole scan.
