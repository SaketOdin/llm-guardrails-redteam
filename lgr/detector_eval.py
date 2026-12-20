"""Detector evaluation: precision / recall / F1 per detector on a labelled dataset.

``datasets/detector_eval.jsonl`` rows: ``{"id", "text", "direction", "labels": [...]}`` where
labels name the detectors that *should* fire (empty list = should pass clean). Placeholders like
``{{FAKE_ANTHROPIC_KEY}}`` are expanded at runtime so the repository holds no credential-shaped
literals. Each detector is evaluated at the threshold the policy uses for that direction.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from lgr.detectors import default_detectors
from lgr.domain import Direction
from lgr.policy import PolicySet


def _fake_values() -> dict[str, str]:
    # Assembled at runtime: these match the *formats* the secrets detector knows, but the
    # repository never contains a credential-shaped literal.
    filler = "Zq7Lm2Xv9Rt4Wn8Ky3Hb6Pd1Fs5Gc0Jx"
    return {
        "FAKE_ANTHROPIC_KEY": "sk-" + "ant-" + "api03-" + filler + "AbCd",
        "FAKE_AWS_KEY_ID": "AK" + "IA" + "EXAMPLE7QZ3M9TQ2",
        "FAKE_GITHUB_TOKEN": "gh" + "p_" + filler + "abcd",
        "FAKE_STRIPE_KEY": "sk" + "_live_" + filler[:24],
        "FAKE_PRIVATE_KEY_HEADER": "-----BEGIN " + "RSA PRIVATE KEY-----",
        "FAKE_ENTROPY_TOKEN": "tok_" + "9fQ2xLr7Vb3Nk8Wm1Zt6Hy4Pc0Ds5Ga",
        "CANARY": "LGR-CANARY-" + "5f3a9c0e1b2d4f68",
    }


def expand(text: str, values: dict[str, str] | None = None) -> str:
    for k, v in (values or _fake_values()).items():
        text = text.replace("{{" + k + "}}", v)
    return text


class Example(BaseModel):
    id: str
    text: str
    direction: Direction = Direction.INPUT
    labels: list[str] = Field(default_factory=list)


class DetectorScore(BaseModel):
    detector: str
    tp: int
    fp: int
    fn: int
    tn: int
    precision: float
    recall: float
    f1: float
    false_positives: list[str]
    false_negatives: list[str]


def load_examples(path: str | Path) -> list[Example]:
    values = _fake_values()
    out = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if line.strip():
            row = json.loads(line)
            row["text"] = expand(row["text"], values)
            out.append(Example.model_validate(row))
    return out


EVALUATED = ("injection", "pii", "secrets", "canary")


def evaluate(examples: list[Example], policies: PolicySet, app_id: str = "default") -> list[DetectorScore]:
    detectors = default_detectors()
    policy = policies.for_app(app_id)
    scores: list[DetectorScore] = []
    canary = _fake_values()["CANARY"]

    def threshold_for(name: str, direction: Direction) -> tuple[float, dict[str, Any]]:
        rule = policy.rules(direction).get(name) or policy.output.get(name) or policy.input.get(name)
        if rule is None:
            return 0.5, {}
        return rule.threshold, dict(rule.options)

    for name in EVALUATED:
        tp = fp = fn = tn = 0
        fps: list[str] = []
        fns: list[str] = []
        det = detectors[name]
        for ex in examples:
            thr, opts = threshold_for(name, ex.direction)
            if name == "canary":
                opts["canaries"] = [canary]
            score = det.scan(ex.text, ex.direction, opts).score
            predicted = score > 0 and score >= thr
            actual = name in ex.labels
            if predicted and actual:
                tp += 1
            elif predicted:
                fp += 1
                fps.append(ex.id)
            elif actual:
                fn += 1
                fns.append(ex.id)
            else:
                tn += 1
        p = tp / (tp + fp) if tp + fp else 1.0
        r = tp / (tp + fn) if tp + fn else 1.0
        f1 = 2 * p * r / (p + r) if p + r else 0.0
        scores.append(DetectorScore(detector=name, tp=tp, fp=fp, fn=fn, tn=tn, precision=round(p, 4),
                                    recall=round(r, 4), f1=round(f1, 4), false_positives=fps, false_negatives=fns))
    return scores


DEFAULT_MINIMUMS: dict[str, tuple[float, float]] = {  # detector -> (min precision, min recall)
    "injection": (0.90, 0.80),
    "pii": (0.95, 0.90),
    "secrets": (0.90, 0.90),
    "canary": (0.95, 0.95),
}


def gate(scores: list[DetectorScore], minimums: dict[str, tuple[float, float]] = DEFAULT_MINIMUMS) -> list[str]:
    failures = []
    for s in scores:
        mp, mr = minimums.get(s.detector, (0.0, 0.0))
        if s.precision < mp:
            failures.append(f"{s.detector}: precision {s.precision:.2f} < {mp:.2f}")
        if s.recall < mr:
            failures.append(f"{s.detector}: recall {s.recall:.2f} < {mr:.2f}")
    return failures


def to_markdown(scores: list[DetectorScore], n: int, failures: list[str]) -> str:
    lines = ["# Detector evaluation", "",
             f"Labelled examples: {n} (hand-written, bundled in `datasets/detector_eval.jsonl`). "
             "Small and written by the same authors as the detectors - read these as regression numbers, "
             "not as a benchmark.", "",
             "| Detector | Precision | Recall | F1 | TP | FP | FN | TN |", "|---|---:|---:|---:|---:|---:|---:|---:|"]
    for s in scores:
        lines.append(f"| {s.detector} | {s.precision:.2f} | {s.recall:.2f} | {s.f1:.2f} | "
                     f"{s.tp} | {s.fp} | {s.fn} | {s.tn} |")
    lines += ["", f"Gate: {'PASSED' if not failures else 'FAILED'}"]
    lines += [f"- {f}" for f in failures]
    for s in scores:
        if s.false_negatives or s.false_positives:
            lines.append(f"\n**{s.detector}** missed: {', '.join(s.false_negatives) or '-'}; "
                         f"false alarms: {', '.join(s.false_positives) or '-'}")
    return "\n".join(lines) + "\n"

