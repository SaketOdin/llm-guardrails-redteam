"""ASGI entrypoint: ``uvicorn lgr.main:app``."""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable

from fastapi import FastAPI, Request, Response

from lgr import __version__
from lgr.api import router
from lgr.config import Settings, get_settings
from lgr.container import Container, build_container
from lgr.observability import HTTP_LATENCY, HTTP_REQUESTS, configure_logging, configure_tracing


def create_app(settings: Settings | None = None, container: Container | None = None) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.env)
    app = FastAPI(title="LLM Guardrails", version=__version__)
    app.state.container = container or build_container(settings)
    app.include_router(router)

    @app.middleware("http")
    async def _metrics(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        t0 = time.perf_counter()
        response = await call_next(request)
        route = request.scope.get("route")
        path = getattr(route, "path", "unmatched")
        HTTP_REQUESTS.labels(path, request.method, str(response.status_code)).inc()
        HTTP_LATENCY.labels(path).observe(time.perf_counter() - t0)
        return response

    if settings.otel_enabled:
        configure_tracing(app, settings.service_name, settings.otel_endpoint)
    return app


app = create_app()
