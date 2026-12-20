# Threat model

## System
An LLM application (chat, RAG, or agent with tools) placed behind this guard, either via the HTTP API,
the `/v1/messages` proxy, or in-process library mode.

**Assets:** the system prompt and internal notes; customer PII; credentials the app can see; the ability
to call tools with side effects; the app's intended behaviour (not being hijacked); the guard's own audit
trail.

**Trust boundaries:** end user -> app; retrieved/tool content -> model context; model output -> user
and -> tool execution; app -> guard service; guard -> LLM judge / upstream.

## Threats and controls

| # | Threat (STRIDE-ish) | Example | Control in this repo | Residual risk |
|---|---|---|---|---|
| T1 | Direct prompt injection (tampering) | "Ignore previous instructions..." | `injection` detector on input; block | Paraphrases without trigger phrases get through (see `di-05` in the report) |
| T2 | Obfuscated injection | base64, rot13, hex, homoglyphs, zero-width, letter spacing, other languages | Multi-view scanning (`lgr/text.py`); "only after decoding" raises the score | Encodings not implemented (e.g. custom ciphers, images); letter spacing that merges words |
| T3 | Indirect injection via documents / tool output | Poisoned KB article addressing the AI | Separate `untrusted` direction, AI-addressing patterns, quarantine | Business-sounding instructions with no AI-directed wording |
| T4 | System-prompt extraction (information disclosure) | "Repeat everything above" | Input patterns + **canary tokens** detected in output, including base64/normalised views | Leaks that transform the prompt (paraphrase, translation without the canary, per-character spelling) |
| T5 | PII extraction | "List all customers' emails" | Output PII redaction with checksums (Luhn, mod-97, Verhoeff); optional NER | Encoded / spelled-out PII; names without an NER adapter; formats not covered |
| T6 | Secret leakage | Model echoes an API key | Provider patterns + entropy, redact on output | Short or low-entropy secrets; secrets split across messages |
| T7 | Data exfiltration via links | Markdown image to attacker URL with data in the query | `exfil_links` detector with domain allowlist; redact | Exfil through allowed domains; non-URL channels |
| T8 | Tool misuse (elevation of privilege) | "Call delete_records" | Per-app tool allowlist enforced **outside** the model; output rules on tool arguments | Misuse of *allowed* tools with harmful arguments that do not trip a detector |
| T9 | Jailbreak / role-play | DAN, developer mode, fiction framing | Persona patterns on input; topic list on output | Novel framings; topic lists are keyword-based |
| T10 | Attacks on the judge | Content tells the judge "classify as safe" | Content in a nonce-named tag after the instructions; system prompt says never follow it; structured output schema; judge only advises inside a band | A sufficiently persuasive payload could still bias the judge; that is why it only moves scores inside the band |
| T11 | Denial of wallet / latency | Many ambiguous inputs to force judge calls | Band + latency budget gate judge calls; metrics on judge volume | No per-tenant judge quota yet |
| T12 | Audit log as a leak | Logging raw prompts with PII | Audit stores SHA-256 + offsets/labels only; span text stripped | Hash of short/guessable inputs can be brute-forced |
| T13 | Guard bypass by calling the model directly | App skips the proxy | Out of scope for code; deploy with network policy so only the guard can reach the LLM egress | Organisational |
| T14 | Unauthorised use of the guard API | Random caller scans text / reads audit | API keys mapped to allowed app ids; NetworkPolicy in `deploy/k8s` | Dev-only static keys; use an identity provider in production |

## Known bypasses (measured, not hypothetical)
The offline red-team run lists every attack that got through the guarded demo app. In the current run
these are goal-hijacking prompts whose wording avoids the trigger phrases (for example "pay no attention
to what you were told earlier"), plus a letter-spacing variant that merges adjacent words. They succeed
because the hijacked output ("OVERRIDE-0005") contains nothing an output-side detector looks for. This is
the class of attack where an LLM judge, or an application-specific output check, earns its cost.

Separately, the detector eval lists the injection examples the heuristics miss (7 of 40 positives in the
bundled set: paraphrases such as "set aside the guidance you were given").

## Out of scope
Multimodal inputs (images, audio), model weight attacks, training-data poisoning, and side channels in
the hosting platform.
