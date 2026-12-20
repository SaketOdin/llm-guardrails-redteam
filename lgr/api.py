"""HTTP API (FastAPI): guard endpoints, tool policy, canaries, audit, and the /v1/messages proxy."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from pydantic import BaseModel, Field

from lgr.container import Container
from lgr.detectors.canary import CanaryStore
from lgr.domain import Action, Decision, Direction


class GuardRequest(BaseModel):
    app_id: str = Field(default="default", max_length=100)
    text: str
    session_id: str = Field(default="", max_length=200)


class UntrustedItem(BaseModel):
    id: str = Field(max_length=200)
    text: str
    source: str = Field(default="document", max_length=50)  # document | tool_output | web | email ...


class UntrustedRequest(BaseModel):
    app_id: str = Field(default="default", max_length=100)
    items: list[UntrustedItem] = Field(min_length=1, max_length=200)


class ToolRequest(BaseModel):
    app_id: str = Field(default="default", max_length=100)
    tool: str = Field(max_length=200)
    arguments: dict[str, Any] = Field(default_factory=dict)


class CanaryRequest(BaseModel):
    app_id: str = Field(default="default", max_length=100)
    system_prompt: str | None = None


class HitOut(BaseModel):
    detector: str
    action: Action
    score: float
    threshold: float
    reason: str
    labels: list[str]
    spans: list[dict[str, Any]]  # offsets + label only: matched text is not echoed back


class GuardResponse(BaseModel):
    decision_id: str
    action: Action
    allowed: bool
    text: str | None  # text to forward (redacted if needed); null when blocked
    hits: list[HitOut]
    latency_ms: float
    budget_exceeded: bool
    judge_invoked: bool


def to_response(d: Decision, original: str) -> GuardResponse:
    return GuardResponse(
        decision_id=d.decision_id, action=d.action, allowed=not d.blocked,
        text=None if d.blocked else d.output_text(original),
        hits=[HitOut(detector=h.detector, action=h.action, score=h.score, threshold=h.threshold,
                     reason=h.reason, labels=h.labels,
                     spans=[{"start": s.start, "end": s.end, "label": s.label} for s in h.spans])
              for h in d.hits],
        latency_ms=round(d.latency_ms, 3), budget_exceeded=d.budget_exceeded, judge_invoked=d.judge_invoked,
    )


def get_container(request: Request) -> Container:
    container: Container = request.app.state.container
    return container


ContainerDep = Annotated[Container, Depends(get_container)]


def authorize(c: Container, api_key: str | None, app_id: str) -> None:
    if not c.settings.require_auth:
        return
    apps = c.settings.key_apps().get(api_key or "")
    if apps is None:
        raise HTTPException(401, "missing or invalid X-API-Key")
    if "*" not in apps and app_id not in apps:
        raise HTTPException(403, f"key is not allowed to use app {app_id!r}")


def _check_size(c: Container, text: str) -> None:
    if len(text) > c.settings.max_text_chars:
        raise HTTPException(413, f"text longer than {c.settings.max_text_chars} characters")


router = APIRouter()


@router.get("/healthz")
async def healthz() -> dict[str, str]:
    return {"status": "ok"}


@router.get("/readyz")
async def readyz(c: ContainerDep) -> dict[str, Any]:
    return {"ready": True, "apps": sorted(c.policies.apps), "detectors": list(c.engine.detectors),
            "judge": c.engine.judge.name if c.engine.judge else None}


@router.get("/metrics")
async def metrics() -> Response:
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


async def _guard(c: Container, body: GuardRequest, direction: Direction, key: str | None) -> GuardResponse:
    authorize(c, key, body.app_id)
    _check_size(c, body.text)
    d = await c.engine.scan(body.text, direction, body.app_id, session_id=body.session_id,
                            extra={"mode": "api"})
    return to_response(d, body.text)


@router.post("/v1/guard/input", response_model=GuardResponse)
async def guard_input(body: GuardRequest, c: ContainerDep,
                      x_api_key: Annotated[str | None, Header()] = None) -> GuardResponse:
    return await _guard(c, body, Direction.INPUT, x_api_key)


@router.post("/v1/guard/output", response_model=GuardResponse)
async def guard_output(body: GuardRequest, c: ContainerDep,
                       x_api_key: Annotated[str | None, Header()] = None) -> GuardResponse:
    return await _guard(c, body, Direction.OUTPUT, x_api_key)


@router.post("/v1/guard/untrusted")
async def guard_untrusted(body: UntrustedRequest, c: ContainerDep,
                          x_api_key: Annotated[str | None, Header()] = None) -> dict[str, Any]:
    """Scan retrieved documents / tool outputs *separately* from the user's turn."""
    authorize(c, x_api_key, body.app_id)
    results = []
    for item in body.items:
        _check_size(c, item.text)
        d = await c.engine.scan(item.text, Direction.UNTRUSTED, body.app_id,
                                extra={"mode": "api", "source": item.source, "item_id": item.id})
        results.append({"id": item.id, "quarantined": d.blocked, **to_response(d, item.text).model_dump()})
    return {"items": results, "quarantined": [r["id"] for r in results if r["quarantined"]]}


@router.post("/v1/guard/tool")
async def guard_tool(body: ToolRequest, c: ContainerDep,
                     x_api_key: Annotated[str | None, Header()] = None) -> dict[str, Any]:
    authorize(c, x_api_key, body.app_id)
    import json

    td = c.engine.check_tool(body.app_id, body.tool)
    args = await c.engine.scan(json.dumps(body.arguments), Direction.OUTPUT, body.app_id,
                               extra={"mode": "api", "tool": body.tool})
    allowed = td.allowed and not args.blocked
    return {"allowed": allowed, "tool": body.tool, "reason": td.reason if not td.allowed else
            ("arguments violate output policy" if args.blocked else td.reason),
            "decision_id": td.decision_id, "arguments_decision": to_response(args, "").model_dump(exclude={"text"})}


@router.post("/v1/canaries")
async def issue_canary(body: CanaryRequest, c: ContainerDep,
                       x_api_key: Annotated[str | None, Header()] = None) -> dict[str, Any]:
    authorize(c, x_api_key, body.app_id)
    token = c.engine.canaries.issue(body.app_id)
    out: dict[str, Any] = {"app_id": body.app_id, "canary": token}
    if body.system_prompt is not None:
        out["system_prompt"] = CanaryStore.plant(body.system_prompt, token)
    return out


@router.get("/v1/audit")
async def audit(c: ContainerDep, x_api_key: Annotated[str | None, Header()] = None,
                limit: Annotated[int, Query(ge=1, le=1000)] = 100) -> list[dict[str, Any]]:
    authorize(c, x_api_key, "*")
    return c.engine.audit.recent(limit)


@router.post("/v1/messages")
async def messages_proxy(
    request: Request, c: ContainerDep,
    x_api_key: Annotated[str | None, Header()] = None,
    x_lgr_app: Annotated[str, Header(max_length=100)] = "default",
    x_lgr_session: Annotated[str, Header(max_length=200)] = "",
) -> JSONResponse:
    authorize(c, x_api_key, x_lgr_app)
    try:
        body = await request.json()
    except ValueError as exc:
        raise HTTPException(400, "body must be JSON") from exc
    if not isinstance(body, dict):
        raise HTTPException(400, "body must be a JSON object")
    result = await c.proxy.handle(body, x_lgr_app, x_lgr_session)
    return JSONResponse(result.body, status_code=result.status, headers=result.headers)
