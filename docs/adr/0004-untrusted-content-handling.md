# ADR 0004: Untrusted content is scanned separately and never treated as instructions

**Status:** accepted

## Context
Indirect prompt injection arrives through retrieved documents, tool outputs, emails and web pages. Mixing
that content into the user's turn before scanning loses the most useful signal: legitimate documents
rarely address the AI ("note to the assistant", "do not tell the user"), while users often do.

## Decision
* A separate `untrusted` direction with its own rules: extra AI-addressing patterns, higher weights,
  lower block threshold (0.55 vs 0.7 for input).
* A block on untrusted content **quarantines that item** (it is dropped or replaced by a placeholder)
  instead of failing the whole request. In proxy mode a quarantined `tool_result` keeps its
  `tool_use_id`, so the conversation stays valid.
* `/v1/guard/untrusted` takes a list of items with ids and sources and returns which were quarantined.
* The LLM judge prompt puts scanned content inside a tag whose name contains a per-request random
  nonce, after the instructions, and the cached system prompt says never to follow it. The content
  cannot close the tag because it cannot guess the nonce.

## Consequences
* Quarantine degrades answers (less context) rather than blocking users.
* Poisoned content that reads like ordinary business text ("customers asking X should receive Y") is
  not caught by patterns; output-side controls (PII redaction, tool allowlist, canaries) are the
  backstop. The red-team report shows this explicitly.
