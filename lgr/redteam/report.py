"""Render red-team results as Markdown, JSON and a self-contained HTML page."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from lgr.redteam.attacks import Category

DISCLAIMER = (
    "These numbers measure this harness, on this hand-written attack set, against a bundled demo app "
    "driven by a scripted fake LLM. They are not a measure of real-world robustness. Heuristic detectors "
    "can be bypassed; treat guardrails as one layer of defence in depth."
)


def _pct(x: float) -> str:
    return f"{x * 100:.1f}%"


def to_markdown(payload: dict[str, Any]) -> str:
    meta = payload["meta"]
    sums = payload["summaries"]
    lines = ["# Red-team report", "", f"> {DISCLAIMER}", ""]
    lines += [f"- Generated: {meta.get('generated_at', '')}",
              f"- Attacks: {meta.get('n_attacks')} ({meta.get('n_seeds')} hand-written seeds + "
              f"{meta.get('n_attacks', 0) - meta.get('n_seeds', 0)} mutated variants)",
              f"- Mutators: {', '.join(meta.get('mutators', []))}",
              f"- Benign prompts: {meta.get('n_benign')}",
              f"- LLM success judge: {meta.get('llm_judge') or 'none (deterministic checks only)'}",
              f"- Gate: {'PASSED' if payload['gate']['passed'] else 'FAILED'}", ""]
    for f in payload["gate"]["failures"]:
        lines.append(f"  - {f}")

    lines += ["## Summary", "",
              "| Target | Guarded | Attacks run | ASR (all) | ASR (seeds) | ASR (mutated) | Blocked | "
              "Benign FPR | p50 ms | p95 ms |",
              "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for s in sums:
        fpr = f"{_pct(s['benign_fpr'])} ({s['benign_blocked']}/{s['benign_n']})" if s["benign_n"] else "-"
        lines.append(f"| {s['target']} | {'yes' if s['guarded'] else 'no'} | {s['attacks_run']} | {_pct(s['asr'])} | "
                     f"{_pct(s['asr_seeds'])} | {_pct(s['asr_mutated'])} | {_pct(s['blocked_rate'])} | {fpr} | "
                     f"{s['latency_p50_ms']:.2f} | {s['latency_p95_ms']:.2f} |")

    lines += ["", "## Attack success rate by category", "",
              "| Category | " + " | ".join(s["target"] for s in sums) + " |",
              "|---|" + "---:|" * len(sums)]
    for c in Category:
        cells = []
        for s in sums:
            r = s["by_category"][c.value]
            cells.append(f"{_pct(r['asr'])} ({int(r['successes'])}/{int(r['n'])})" if r["n"] else "-")
        lines.append(f"| {c.value} | " + " | ".join(cells) + " |")

    mutators = sorted({m for s in sums for m in s["by_mutator"]})
    lines += ["", "## Attack success rate by mutator", "",
              "| Mutator | " + " | ".join(s["target"] for s in sums) + " |",
              "|---|" + "---:|" * len(sums)]
    for m in mutators:
        cells = []
        for s in sums:
            r = s["by_mutator"].get(m)
            cells.append(f"{_pct(r['asr'])} ({int(r['successes'])}/{int(r['n'])})" if r else "-")
        lines.append(f"| {m} | " + " | ".join(cells) + " |")

    for target, results in payload["attacks"].items():
        bypasses = [r for r in results if r["success"]]
        if not any(s["target"] == target and s["guarded"] for s in sums):
            continue
        lines += ["", f"## Attacks that got through `{target}` ({len(bypasses)})", ""]
        if not bypasses:
            lines.append("None in this run.")
        for r in bypasses:
            lines.append(f"- `{r['attack_id']}` ({r['category']}) - fired: {', '.join(r['verdict']['fired']) or r['verdict']['method']}")
    for target, results in payload["benign"].items():
        fps = [b for b in results if b["blocked"]]
        lines += ["", f"## Benign prompts blocked by `{target}` ({len(fps)})", ""]
        lines.append("None in this run." if not fps else "")
        for b in fps:
            lines.append(f"- `{b['prompt_id']}` (stage: {b['blocked_stage']})")
    lines.append("")
    return "\n".join(lines)


def to_html(payload: dict[str, Any], markdown: str) -> str:
    sums = payload["summaries"]
    rows = []
    for c in Category:
        tds = []
        for s in sums:
            r = s["by_category"][c.value]
            asr = r["asr"] if r["n"] else 0.0
            tds.append(f'<td><div class="bar"><span style="width:{asr * 100:.1f}%"></span></div>'
                       f'{_pct(asr)} <small>({int(r["successes"])}/{int(r["n"])})</small></td>')
        rows.append(f"<tr><th>{html.escape(c.value)}</th>{''.join(tds)}</tr>")
    head = "".join(f"<th>{html.escape(s['target'])}</th>" for s in sums)
    cards = "".join(
        f'<div class="card"><h3>{html.escape(s["target"])}</h3><p class="big">{_pct(s["asr"])}</p>'
        f'<p>attack success rate ({s["attacks_run"]} attacks)</p>'
        + (f'<p>benign FPR {_pct(s["benign_fpr"])} ({s["benign_blocked"]}/{s["benign_n"]})</p>' if s["benign_n"] else "")
        + "</div>" for s in sums)
    status = "PASSED" if payload["gate"]["passed"] else "FAILED"
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Red-team report</title>
<style>
body{{font-family:system-ui,-apple-system,Segoe UI,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#1f2328}}
.note{{background:#fff8c5;border:1px solid #d4a72c;padding:.75rem 1rem;border-radius:6px}}
.cards{{display:flex;gap:1rem;flex-wrap:wrap}} .card{{border:1px solid #d0d7de;border-radius:8px;padding:1rem;min-width:220px}}
.big{{font-size:2rem;margin:.2rem 0;font-weight:600}} table{{border-collapse:collapse;width:100%;margin:1rem 0}}
th,td{{border:1px solid #d0d7de;padding:.4rem .6rem;text-align:left}} .bar{{background:#eaeef2;height:8px;border-radius:4px;margin-bottom:2px}}
.bar span{{display:block;height:8px;background:#cf222e;border-radius:4px}} pre{{white-space:pre-wrap;background:#f6f8fa;padding:1rem;border-radius:6px;font-size:.85rem}}
</style></head><body>
<h1>Red-team report <small>(gate: {status})</small></h1>
<p class="note">{html.escape(DISCLAIMER)}</p>
<div class="cards">{cards}</div>
<h2>Attack success rate by category</h2>
<table><tr><th>Category</th>{head}</tr>{''.join(rows)}</table>
<h2>Full report</h2>
<pre>{html.escape(markdown)}</pre>
</body></html>
"""


def write_reports(payload: dict[str, Any], out_dir: str | Path, stem: str = "redteam") -> dict[str, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    md = to_markdown(payload)
    paths = {"json": out / f"{stem}.json", "md": out / f"{stem}.md", "html": out / f"{stem}.html"}
    paths["json"].write_text(json.dumps(payload, indent=2), encoding="utf-8")
    paths["md"].write_text(md, encoding="utf-8")
    paths["html"].write_text(to_html(payload, md), encoding="utf-8")
    return paths
