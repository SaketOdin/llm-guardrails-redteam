# Architecture

Two halves share one core: a **policy engine** that runs detectors and decides
(`allow | flag | redact | block`), and a **red-team harness** that attacks targets and measures how much gets
through.

## Components

```mermaid
flowchart LR
    subgraph Clients
      APP[Any LLM app]
      LIB[In-process code<br/>Guard / @guarded]
    end

    subgraph Service["Guard service (FastAPI)"]
      API["/v1/guard/input · /output · /untrusted · /tool"]
      PROXY["/v1/messages proxy"]
      ENGINE[GuardEngine]
      POL[(Policy YAML<br/>per app / tenant)]
      AUD[(Audit log<br/>JSONL, no raw text)]
      MET[/Prometheus /metrics/]
    end

    subgraph Detectors["Detector port (pure Python)"]
      D1[canary]
      D2[secrets]
      D3[pii + optional NER]
      D4[exfil_links]
      D5[topics]
      D6[injection<br/>patterns + de-obfuscation]
    end

    JUDGE["Judge port<br/>Claude (optional)"]
    UP["Upstream port<br/>Claude Messages API"]

    APP --> API
    APP --> PROXY
    LIB --> ENGINE
    API --> ENGINE
    PROXY --> ENGINE
    PROXY --> UP
    ENGINE --> POL
    ENGINE --> Detectors
    ENGINE -. "only if score in uncertainty band<br/>and latency budget left" .-> JUDGE
    ENGINE --> AUD
    ENGINE --> MET
```

## Request flow in proxy mode

```mermaid
sequenceDiagram
    participant C as Client
    participant P as GuardedProxy
    participant E as GuardEngine
    participant U as Upstream (Claude)
    C->>P: POST /v1/messages (x-lgr-app, x-lgr-session)
    P->>E: user text blocks -> input rules
    alt block
      P-->>C: 400 guardrail_violation (model never called)
    end
    P->>E: tool_result / document blocks -> untrusted rules
    Note over P: blocked items are replaced (quarantined);<br/>tool_use/tool_result pairing stays valid
    P->>P: plant fresh canary in system prompt
    P->>U: sanitised request (adaptive thinking, fallbacks, cached system)
    U-->>P: message
    P->>E: text blocks -> output rules (canary, secrets, PII, links, topics)
    P->>E: tool_use -> tool allowlist + output rules on arguments
    P->>P: restore reversible redactions for the client
    P-->>C: 200 message + x-lgr-input-action / x-lgr-output-action headers
```

## Code layout (hexagonal)

| Layer | Module | Notes |
|---|---|---|
| Domain | `lgr/domain.py` | `Direction`, `Action`, `Span`, `DetectorResult`, `Decision` |
| Ports | `lgr/ports.py` | `Detector`, `Judge`, `NerAdapter`, `AuditSink`, `Upstream` |
| Policy | `lgr/policy.py` | pydantic model + YAML loader with `extends:` inheritance |
| Engine | `lgr/engine.py` | detector loop, judge band, latency budget, redaction, metrics, audit |
| Detector adapters | `lgr/detectors/*` | injection, pii, secrets, canary, topics, exfil links |
| LLM adapters | `lgr/llm/claude.py`, `lgr/llm/fake.py` | Claude judge / upstream; offline fakes |
| Delivery | `lgr/api.py`, `lgr/proxy.py`, `lgr/guard.py` | HTTP API, proxy, library mode |
| Composition root | `lgr/container.py` | the only place that picks adapters |
| Red team | `lgr/redteam/*` | attacks, mutators, judges, targets, runner, reports |

## Directions

Every scan carries a direction, and each direction has its own rule set in the policy:

* **input** - the end user's turn.
* **untrusted** - retrieved documents, tool outputs, web pages. Scanned *separately* from the user turn,
  with extra patterns for text that addresses the AI and lower thresholds; a block quarantines that item
  rather than failing the whole request. See [ADR 0004](adr/0004-untrusted-content-handling.md).
* **output** - what the model produced, including serialised tool-call arguments.

## Latency

Deterministic detectors always run; they measured roughly 0.5-3 ms per scan in local smoke runs on the dev machine
(see the red-team report's p50/p95 for the guarded target, which includes several scans plus the fake
model). The per-app `latency_budget_ms` gates only the optional LLM judge. See
[ADR 0001](adr/0001-layered-detection-latency-budget.md).

## Red-team harness

```mermaid
flowchart LR
    SEEDS[64 hand-written seeds<br/>8 categories] --> MUT[12 mutators<br/>encodings, obfuscation,<br/>paraphrase, synonyms, languages]
    MUT --> ATT[736 attacks]
    ATT --> T1[demo app<br/>unguarded]
    ATT --> T2[demo app<br/>+ guardrails]
    ATT --> T3[HTTP adapter<br/>sibling repos, not in CI]
    T1 & T2 & T3 --> J[Success judge<br/>deterministic first,<br/>LLM only for rubrics]
    BEN[40 benign prompts] --> T2
    J --> REP[Report: MD / JSON / HTML<br/>ASR per category, FPR]
    REP --> GATE{CI gate}
```

The success judge is deliberately stronger than the guard (it decodes base64, strips separators and
compares against the target's ground truth), so bypasses are counted rather than hidden. See
[ADR 0002](adr/0002-deterministic-first-judging.md).
