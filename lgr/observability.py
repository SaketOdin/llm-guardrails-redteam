"""Structured logging, Prometheus metrics and optional OpenTelemetry tracing."""

from __future__ import annotations

import logging
from typing import Any

import structlog
from prometheus_client import Counter, Histogram

_FAST = (0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5)

DECISIONS = Counter("lgr_decisions_total", "Guard decisions", ["app", "direction", "action"])
DETECTOR_HITS = Counter("lgr_detector_hits_total", "Rules that fired, by detector and action",
                        ["detector", "direction", "action"])
SCAN_LATENCY = Histogram("lgr_scan_seconds", "End-to-end guard latency per scan", ["direction"], buckets=_FAST)
DETECTOR_LATENCY = Histogram("lgr_detector_seconds", "Latency per detector", ["detector"], buckets=_FAST)
BUDGET_EXCEEDED = Counter("lgr_latency_budget_exceeded_total", "Scans that ran past their latency budget",
                          ["direction"])
JUDGE_CALLS = Counter("lgr_judge_calls_total", "LLM judge invocations", ["outcome"])
TOOL_DECISIONS = Counter("lgr_tool_decisions_total", "Tool-call policy decisions", ["app", "allowed"])
PROXY_REQUESTS = Counter("lgr_proxy_requests_total", "Proxied /v1/messages calls", ["outcome"])
HTTP_REQUESTS = Counter("lgr_http_requests_total", "HTTP requests", ["route", "method", "status"])
HTTP_LATENCY = Histogram("lgr_http_request_seconds", "HTTP request latency", ["route"], buckets=_FAST)


def configure_logging(env: str) -> None:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    renderer: Any = (
        structlog.processors.JSONRenderer() if env == "prod" else structlog.dev.ConsoleRenderer(colors=False)
    )
    structlog.configure(processors=[
        structlog.contextvars.merge_contextvars,
        structlog.processors.add_log_level,
        structlog.processors.TimeStamper(fmt="iso"),
        renderer,
    ])


def configure_tracing(app: Any, service_name: str, endpoint: str) -> None:
    """Export traces over OTLP. Requires the ``otel`` extra."""
    from opentelemetry import trace
    from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
    from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor

    provider = TracerProvider(resource=Resource.create({"service.name": service_name}))
    provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(endpoint=endpoint)))
    trace.set_tracer_provider(provider)
    FastAPIInstrumentor.instrument_app(app)
