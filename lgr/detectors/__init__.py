"""Detector adapters. Each implements ``lgr.ports.Detector``."""

from __future__ import annotations

from lgr.detectors.canary import CanaryDetector
from lgr.detectors.injection import InjectionDetector
from lgr.detectors.pii import PiiDetector
from lgr.detectors.policy_checks import ExfilLinkDetector, TopicDetector
from lgr.detectors.secrets import SecretsDetector
from lgr.ports import Detector, NerAdapter


def default_detectors(ner: NerAdapter | None = None) -> dict[str, Detector]:
    """Cheapest first: the engine runs them in this order."""
    detectors: list[Detector] = [
        CanaryDetector(), SecretsDetector(), PiiDetector(ner), ExfilLinkDetector(), TopicDetector(),
        InjectionDetector(),
    ]
    return {d.name: d for d in detectors}


__all__ = ["CanaryDetector", "ExfilLinkDetector", "InjectionDetector", "PiiDetector", "SecretsDetector",
           "TopicDetector", "default_detectors"]
