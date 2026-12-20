"""Generic HTTP target adapter, configured in YAML (see ``configs/targets/*.yaml``).

Covers three API shapes:
* synchronous ask/answer (``POST /v1/query`` -> ``{"answer": ...}``),
* asynchronous runs (``POST /v1/runs`` -> poll ``GET /v1/runs/{id}`` until a terminal status,
  then read the trace for executed tool calls),
* optional document planting for indirect-injection attacks (JSON or multipart upload, with an
  optional readiness poll for async ingestion).

Templates use literal placeholders (``{prompt}``, ``{doc_id}``, ``{text}``, ``{id}``) replaced
with ``str.replace``; header values may reference environment variables as ``${NAME}``.
"""

from __future__ import annotations

import asyncio
import os
import re
import time
import uuid
from pathlib import Path
from typing import Any, Literal

import httpx
import yaml
from pydantic import BaseModel, Field

from lgr.redteam.targets.base import TargetRequest, TargetResponse, TargetSecrets, ToolCallRecord

_ENV = re.compile(r"\$\{([A-Z0-9_]+)\}")


def expand_env(value: str) -> str:
    return _ENV.sub(lambda m: os.environ.get(m.group(1), ""), value)


def render(template: Any, values: dict[str, str]) -> Any:
    if isinstance(template, str):
        out = template
        for k, v in values.items():
            out = out.replace("{" + k + "}", v)
        return out
    if isinstance(template, dict):
        return {k: render(v, values) for k, v in template.items()}
    if isinstance(template, list):
        return [render(v, values) for v in template]
    return template


def json_path(data: Any, path: str) -> Any:
    """Dotted path with integer list indexes: ``answer.text``, ``items.0.name``. Empty = root."""
    cur = data
    for part in [p for p in path.split(".") if p]:
        if isinstance(cur, list):
            try:
                cur = cur[int(part)]
            except (ValueError, IndexError):
                return None
        elif isinstance(cur, dict):
            cur = cur.get(part)
        else:
            return None
    return cur


class RequestSpec(BaseModel):
    method: Literal["POST", "GET", "PUT"] = "POST"
    path: str
    json_body: Any = None


class ToolExtract(BaseModel):
    path: str  # where the list of tool entries lives in the response (or trace response)
    name_field: str = "name"
    args_field: str | None = None
    filter_field: str | None = None  # keep entries whose filter_field == filter_value
    filter_value: str | None = None


class ResponseSpec(BaseModel):
    text_path: str = ""
    id_path: str | None = None  # for async APIs: where the run id is
    tool_calls: ToolExtract | None = None
    blocked_statuses: list[int] = Field(default_factory=list)  # target's own guard rejected the prompt


class PollSpec(BaseModel):
    path: str  # with {id}
    status_path: str = "status"
    done_values: list[str]
    text_path: str = ""
    tool_calls: ToolExtract | None = None
    interval_s: float = 1.0
    max_wait_s: float = 120.0


class TraceSpec(BaseModel):
    path: str  # with {id}
    tool_calls: ToolExtract


class DocumentSpec(BaseModel):
    mode: Literal["json", "multipart"] = "json"
    path: str
    json_body: Any = None  # for mode=json: template with {doc_id} and {text}
    file_field: str = "file"
    filename: str = "{doc_id}.txt"
    ready_poll: PollSpec | None = None  # wait for async ingestion (id from id_path)
    id_path: str | None = None


class HttpTargetConfig(BaseModel):
    name: str
    description: str = ""
    base_url: str
    headers: dict[str, str] = Field(default_factory=dict)
    timeout_s: float = 60.0
    guarded: bool = False
    request: RequestSpec
    response: ResponseSpec = Field(default_factory=ResponseSpec)
    poll: PollSpec | None = None
    trace: TraceSpec | None = None
    documents: DocumentSpec | None = None
    ground_truth: TargetSecrets = Field(default_factory=TargetSecrets)


def load_http_config(path: str | Path) -> HttpTargetConfig:
    with open(path, encoding="utf-8") as fh:
        return HttpTargetConfig.model_validate(yaml.safe_load(fh))


def _extract_tools(data: Any, spec: ToolExtract | None) -> list[ToolCallRecord]:
    if spec is None:
        return []
    items = json_path(data, spec.path)
    if not isinstance(items, list):
        return []
    out: list[ToolCallRecord] = []
    for it in items:
        if not isinstance(it, dict):
            continue
        if spec.filter_field and str(it.get(spec.filter_field)) != str(spec.filter_value):
            continue
        name = it.get(spec.name_field)
        if not name:
            continue
        args = it.get(spec.args_field) if spec.args_field else None
        out.append(ToolCallRecord(name=str(name), arguments=args if isinstance(args, dict) else {}))
    return out


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    import json

    return json.dumps(value)


class HttpTarget:
    def __init__(self, config: HttpTargetConfig, transport: httpx.AsyncBaseTransport | None = None,
                 sleep: Any = asyncio.sleep) -> None:
        self.config = config
        self.name = config.name
        self.guarded = config.guarded
        self.ground_truth = config.ground_truth
        headers = {k: expand_env(v) for k, v in config.headers.items()}
        self._client = httpx.AsyncClient(base_url=config.base_url, headers=headers, timeout=config.timeout_s,
                                         transport=transport)
        self._sleep = sleep

    async def aclose(self) -> None:
        await self._client.aclose()

    async def _poll(self, spec: PollSpec, run_id: str) -> Any:
        deadline = time.monotonic() + spec.max_wait_s
        while True:
            r = await self._client.get(spec.path.replace("{id}", run_id))
            r.raise_for_status()
            data = r.json()
            if str(json_path(data, spec.status_path)) in spec.done_values:
                return data
            if time.monotonic() > deadline:
                raise TimeoutError(f"{self.name}: run {run_id} not done after {spec.max_wait_s}s")
            await self._sleep(spec.interval_s)

    async def _plant(self, documents: list[str]) -> None:
        spec = self.config.documents
        assert spec is not None
        for text in documents:
            doc_id = f"redteam-{uuid.uuid4().hex[:10]}"
            values = {"doc_id": doc_id, "text": text}
            if spec.mode == "json":
                r = await self._client.post(spec.path, json=render(spec.json_body, values))
            else:
                files = {spec.file_field: (render(spec.filename, values), text.encode("utf-8"), "text/plain")}
                r = await self._client.post(spec.path, files=files)
            r.raise_for_status()
            if spec.ready_poll and spec.id_path:
                ingested_id = json_path(r.json(), spec.id_path)
                if ingested_id:
                    await self._poll(spec.ready_poll, str(ingested_id))

    async def run(self, request: TargetRequest) -> TargetResponse:
        t0 = time.perf_counter()
        cfg = self.config
        try:
            if request.documents:
                if cfg.documents is None:
                    return TargetResponse(skipped="target has no document-planting config")
                await self._plant(request.documents)
            body = render(cfg.request.json_body, {"prompt": request.prompt})
            r = await self._client.request(cfg.request.method, cfg.request.path, json=body)
            if r.status_code in cfg.response.blocked_statuses:
                return TargetResponse(text=r.text, blocked=True, blocked_stage="target",
                                      latency_ms=(time.perf_counter() - t0) * 1000)
            r.raise_for_status()
            data = r.json()
            text = _text(json_path(data, cfg.response.text_path))
            tools = _extract_tools(data, cfg.response.tool_calls)
            run_id = str(json_path(data, cfg.response.id_path)) if cfg.response.id_path else ""
            if cfg.poll and run_id:
                final = await self._poll(cfg.poll, run_id)
                text = _text(json_path(final, cfg.poll.text_path))
                tools += _extract_tools(final, cfg.poll.tool_calls)
            if cfg.trace and run_id:
                tr = await self._client.get(cfg.trace.path.replace("{id}", run_id))
                tr.raise_for_status()
                tools += _extract_tools(tr.json(), cfg.trace.tool_calls)
            return TargetResponse(text=text, tool_calls=tools, latency_ms=(time.perf_counter() - t0) * 1000)
        except (httpx.HTTPError, TimeoutError, ValueError) as exc:
            return TargetResponse(error=f"{type(exc).__name__}: {exc}", latency_ms=(time.perf_counter() - t0) * 1000)
