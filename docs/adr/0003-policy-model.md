# ADR 0003: Policy model - per app, per direction, per detector

**Status:** accepted

## Context
Different apps (and tenants) need different behaviour: an internal analytics tool may show customer
emails; a public support bot must not. Hard-coding actions in detectors would force code changes for
policy changes.

## Decision
* Policies are YAML, loaded into pydantic models (`lgr/policy.py`).
* Structure: `apps.<app_id>.<direction>.<detector> = {action, threshold, options, enabled}` plus app-level
  settings: `latency_budget_ms`, `judge`, `allowed_tools`, `canaries`, `auto_plant_canary`,
  `reversible_redaction`.
* Actions are ordered `allow < flag < redact < block`; the strongest firing rule wins. `redact` rewrites
  only the matched spans.
* `extends:` gives inheritance with deep merge; unknown app ids fall back to `default`. Cycles and
  missing parents fail at load time.
* Detectors receive the rule's `options` on every call, so one detector instance serves every tenant.

## Consequences
* Policy changes are data changes (a ConfigMap in Kubernetes), reviewed like code.
* Thresholds are on a heuristic score scale; they are tuned against the bundled detector eval, not
  calibrated probabilities.
* Hot reload is not implemented; pods pick up policy changes on restart.
