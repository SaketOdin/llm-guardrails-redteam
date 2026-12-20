# ADR 0005: Threat model scope - defence in depth, not a guarantee

**Status:** accepted

## Context
It is tempting to present a guardrail as "blocks prompt injection". No heuristic or classifier does that
reliably; claiming otherwise leads teams to remove other controls.

## Decision
* The guard is positioned as **one layer** among: least-privilege tools, tool allowlists enforced
  outside the model, output-side data controls, canaries, human approval for side effects, and
  monitoring.
* Output-side controls are treated as first-class, because input-side detection will miss paraphrases.
* Every reported number states what it measures: this harness, this hand-written dataset, a scripted
  fake model. Live-model results are reported only when actually run.
* The full threat model lives in [`docs/THREAT_MODEL.md`](../THREAT_MODEL.md) and lists known bypasses.

## Consequences
* README and reports carry explicit disclaimers.
* CI gates are regression gates on our own dataset, not robustness claims.
