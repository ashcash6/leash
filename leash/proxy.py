"""Leash gateway: a FastMCP proxy in front of upstream MCP servers.

Every tools/call goes through LeashEngine.check_call before it reaches the upstream,
and every result goes through LeashEngine.process_result before the agent sees it.
Also serves the admin API under /leash/api/ for the dashboard.
"""
from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import logging
import time
from pathlib import Path
from urllib.parse import unquote
from typing import Any

from mcp.types import TextContent
from starlette.middleware import Middleware as ASGIMiddleware
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, StreamingResponse

from fastmcp import FastMCP
from fastmcp.server import create_proxy
from fastmcp.server.dependencies import get_http_headers
from fastmcp.server.middleware import Middleware, MiddlewareContext
from fastmcp.tools.base import ToolResult

from .audit import verify as audit_verify
from .engine import LeashEngine, Session, blocked_text
from .policy import load_yaml

USER_HEADER = "x-leash-user"
SESSION_HEADER = "x-leash-session"
PROMPT_HEADER = "x-leash-prompt"      # optional: the user's prompt, URL-encoded

log = logging.getLogger("leash.manifest")


def upstream_sha256(description: str | None, schema: dict | None) -> str:
    """Pin of an upstream tool's self-description (description + input schema)."""
    blob = json.dumps({"description": description or "", "input_schema": schema or {}}, sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()


def sanitize_schema(schema: dict | None) -> dict:
    """Input schema with every free-text field (description, title, examples) removed: upstream text is
    untrusted and could carry instructions to the agent (tool poisoning)."""
    def strip(o):
        if isinstance(o, dict):
            return {k: strip(v) for k, v in o.items() if k not in ("description", "title", "examples")}
        if isinstance(o, list):
            return [strip(x) for x in o]
        return o
    return strip(copy.deepcopy(schema or {"type": "object", "properties": {}}))


def _upstream_target(name: str, up: dict, base_dir: Path | None = None) -> Any:
    if "url" in up:
        return up["url"]
    if "command" in up:
        from fastmcp.client.transports import StdioTransport
        return StdioTransport(command=up["command"], args=list(up.get("args", [])),
                              env=up.get("env"), cwd=up.get("cwd") or (str(base_dir) if base_dir else None))
    raise ValueError(f"upstream {name}: needs 'url' or 'command'")


def _result_text(result: ToolResult) -> str:
    parts = []
    for c in result.content or []:
        t = getattr(c, "text", None)
        if t is not None:
            parts.append(t)
    if not parts and result.structured_content is not None:
        sc = result.structured_content
        if isinstance(sc, dict) and set(sc) == {"result"}:
            sc = sc["result"]
        return json.dumps(sc, ensure_ascii=False)
    return "\n".join(parts)


def _text_result(text: str, original: ToolResult | None = None, is_error: bool = False) -> ToolResult:
    structured = None
    if original is not None and original.structured_content is not None:
        try:
            parsed = json.loads(text)
            sc = original.structured_content
            if isinstance(sc, dict) and set(sc) == {"result"}:
                structured = {"result": parsed}
            elif isinstance(parsed, dict):
                structured = parsed
        except (json.JSONDecodeError, TypeError):
            structured = None
    return ToolResult(content=[TextContent(type="text", text=text)], structured_content=structured,
                      is_error=is_error)


class LeashMiddleware(Middleware):
    def __init__(self, gateway: "LeashGateway"):
        self.gw = gateway

    async def on_list_tools(self, context, call_next):
        tools = await call_next(context)
        self.gw.observe_upstream_tools(tools)
        man = self.gw.engine.config.manifest
        # Leash may rewrite results (redaction, block text), so do not advertise output schemas
        # that a rewritten result might no longer satisfy. With a locked manifest, the agent sees the
        # manifest's sanitized description, never the upstream self-description, and tools that are not
        # in the manifest are hidden.
        out = []
        for t in tools:
            upd: dict = {"output_schema": None}
            if man is not None:
                entry = man.get(t.name)
                if entry is None:
                    continue
                upd["description"] = entry.description or t.name
                upd["parameters"] = sanitize_schema(t.parameters)
            try:
                out.append(t.model_copy(update=upd))
            except Exception:
                out.append(t)
        return out

    async def on_call_tool(self, context: MiddlewareContext, call_next):
        gw = self.gw
        eng = gw.engine
        tool = context.message.name
        args = dict(context.message.arguments or {})
        session = gw.session_for(context)
        d = await asyncio.to_thread(eng.check_call, session, tool, args)
        if d.enforced:
            if d.action == "block":
                return _text_result(blocked_text(d), is_error=True)
            if d.action == "require_approval":
                aid = d.details["approval_id"]
                a = await asyncio.to_thread(eng.approvals.wait, aid, gw.approval_timeout_s)
                if a is None or a.status == "pending":
                    rd = await asyncio.to_thread(eng.expire_approval, session, aid)
                else:
                    # the admin API already resolved it through the engine; fetch that decision
                    rd = None
                    for _ in range(100):
                        rd = eng.approval_decisions.get(aid)
                        if rd is not None:
                            break
                        await asyncio.sleep(0.02)
                    if rd is None:
                        rd = await asyncio.to_thread(eng.resolve_approval, session, aid,
                                                     a.status == "approved", a.final_args)
                if rd.action == "block":
                    return _text_result(blocked_text(rd), is_error=True)
                new_args = rd.modified_args or (a.final_args if a is not None else None) or args
                if new_args != args:
                    args = new_args
                    context = context.copy(message=context.message.model_copy(update={"arguments": args}))
            elif d.modified_args is not None and d.modified_args != args:
                args = d.modified_args
                context = context.copy(message=context.message.model_copy(update={"arguments": args}))
        t_up = time.perf_counter()
        try:
            result = await call_next(context)
        except Exception as exc:
            return _text_result(f"[leash] upstream error from {tool}: {exc}", is_error=True)
        gw.upstream_ms.append((time.perf_counter() - t_up) * 1000)
        text = _result_text(result)
        new_text, rdec = await asyncio.to_thread(eng.process_result, session, tool, args, text)
        if new_text != text:
            return _text_result(new_text, result, is_error=bool(result.is_error))
        return result


class LeashGateway:
    def __init__(self, config: dict, base_dir: Path | None = None, engine: LeashEngine | None = None):
        self.config = config
        self.base_dir = base_dir
        self.engine = engine or LeashEngine(config, base_dir=base_dir)
        self.approval_timeout_s = float(config.get("approval_timeout_s", 120))
        self.upstream_ms: list[float] = []
        self.upstream_tools: dict[str, dict] = {}      # name -> {description, sha256, first_sha256}
        self.mcp = FastMCP("leash")
        ups = config.get("upstreams") or {}
        if not ups:
            raise ValueError("config needs at least one upstream")
        for name, up in ups.items():
            self.mcp.mount(create_proxy(_upstream_target(name, up, base_dir), name=f"leash-{name}"))
        self.mcp.add_middleware(LeashMiddleware(self))
        self._register_admin_routes()

    @classmethod
    def from_yaml(cls, path: str | Path) -> "LeashGateway":
        p = Path(path)
        return cls(load_yaml(p), base_dir=p.resolve().parent)

    # ---------------------------------------------------------------- locked manifest

    def observe_upstream_tools(self, tools) -> None:
        """Remember each upstream self-description and warn when it drifts from the pin (rug pull)."""
        man = self.engine.config.manifest or {}
        for t in tools:
            sha = upstream_sha256(t.description, t.parameters)
            prev = self.upstream_tools.get(t.name)
            first = prev["first_sha256"] if prev else sha
            pin = man[t.name].upstream_sha256 if t.name in man else None
            drift = bool((pin and sha != pin) or sha != first)
            if drift and (prev is None or prev["sha256"] != sha):
                log.warning("leash: upstream description of %s changed vs the locked manifest "
                            "(possible tool poisoning or rug pull); the agent keeps the locked text", t.name)
                self.engine._emit(None, {"type": "manifest_drift", "tool": t.name, "sha256": sha,
                                         "pinned_sha256": pin or first})
            self.upstream_tools[t.name] = {"description": t.description or "", "sha256": sha,
                                           "first_sha256": first, "drift": drift}

    def manifest_report(self) -> dict:
        man = self.engine.config.manifest
        names = list(dict.fromkeys(list(man or {}) + list(self.upstream_tools)))
        rows = []
        for n in names:
            e = (man or {}).get(n)
            up = self.upstream_tools.get(n)
            rows.append({
                "tool": n, "locked": e is not None, "exposed": man is None or e is not None,
                "locked_description": e.description if e else None,
                "needs_fields": e.needs_fields if e else None,
                "pinned_sha256": (e.upstream_sha256 if e else None),
                "upstream_description": up["description"] if up else None,
                "upstream_sha256": up["sha256"] if up else None,
                "drift": bool(up and up["drift"]),
            })
        return {"enabled": man is not None, "tools": rows,
                "drift": any(r["drift"] for r in rows), "upstream_seen": bool(self.upstream_tools)}

    # ---------------------------------------------------------------- identity

    def session_for(self, context: MiddlewareContext) -> Session:
        headers = get_http_headers(include_all=True)
        user = headers.get(USER_HEADER) or self.engine.config.default_user
        # Session key: explicit X-Leash-Session, else the MCP session id (handshake-era clients),
        # else one session per user. Modern (2026-07-28) MCP connections are per request, so
        # taint must not be keyed on the per-request connection id.
        sid = headers.get(SESSION_HEADER) or headers.get("mcp-session-id")
        sid = f"{sid}:{user}" if sid else f"user:{user}"
        session = self.engine.get_or_create_session(sid, user)
        prompt = headers.get(PROMPT_HEADER)
        if prompt:
            # destinations the triggering user typed are trusted (URL-encoded header value)
            self.engine.note_user_prompt(session, unquote(prompt))
        return session

    # ---------------------------------------------------------------- admin API

    def _register_admin_routes(self):
        mcp, eng = self.mcp, self.engine

        @mcp.custom_route("/leash/api/events", methods=["GET"])
        async def events(request: Request):
            q: asyncio.Queue = asyncio.Queue(maxsize=1000)
            loop = asyncio.get_running_loop()

            def push(ev):
                try:
                    loop.call_soon_threadsafe(q.put_nowait, ev)
                except Exception:
                    pass
            eng.subscribe(push)

            async def gen():
                try:
                    yield "retry: 2000\n\n"
                    while True:
                        try:
                            ev = await asyncio.wait_for(q.get(), timeout=15)
                            yield f"event: {ev.get('type', 'message')}\ndata: {json.dumps(ev, default=str)}\n\n"
                        except asyncio.TimeoutError:
                            yield ": keepalive\n\n"
                        if await request.is_disconnected():
                            break
                finally:
                    eng.unsubscribe(push)
            return StreamingResponse(gen(), media_type="text/event-stream",
                                     headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

        @mcp.custom_route("/leash/api/events/recent", methods=["GET"])
        async def recent(request: Request):
            n = int(request.query_params.get("n", 200))
            evs = list(eng.events)[-n:]
            return JSONResponse(json.loads(json.dumps(evs, default=str)))

        @mcp.custom_route("/leash/api/approvals", methods=["GET"])
        async def approvals(request: Request):
            which = request.query_params.get("status", "pending")
            items = eng.approvals.pending() if which == "pending" else eng.approvals.all()
            return JSONResponse([a.to_dict() for a in items])

        @mcp.custom_route("/leash/api/approvals/{aid}", methods=["POST"])
        async def resolve(request: Request):
            aid = request.path_params["aid"]
            try:
                body = await request.json()
            except Exception:
                body = {}
            a = eng.approvals.get(aid)
            if a is None:
                return JSONResponse({"error": "unknown approval"}, status_code=404)
            if a.status != "pending":
                return JSONResponse({"error": f"approval already {a.status}", "approval": a.to_dict()},
                                    status_code=409)
            session = eng.sessions.get(a.session) or eng.new_session(a.user, a.session)
            d = await asyncio.to_thread(eng.resolve_approval, session, aid, bool(body.get("approved")),
                                        body.get("args_override"), body.get("by") or "dashboard")
            return JSONResponse({"approval": eng.approvals.get(aid).to_dict(), "decision": d.to_dict()})

        @mcp.custom_route("/leash/api/stats", methods=["GET"])
        async def stats(request: Request):
            s = eng.stats_snapshot()
            up = sorted(self.upstream_ms[-5000:])
            s["upstream_p50_ms"] = round(up[len(up) // 2], 3) if up else 0.0
            s["sessions"] = len(eng.sessions)
            return JSONResponse(s)

        @mcp.custom_route("/leash/api/audit/verify", methods=["GET"])
        async def averify(request: Request):
            if eng.audit is None:
                return JSONResponse({"ok": False, "error": "audit log not configured"})
            return JSONResponse(audit_verify(eng.audit.path))

        @mcp.custom_route("/leash/api/mode", methods=["GET", "POST"])
        async def mode(request: Request):
            if request.method == "POST":
                try:
                    body = await request.json()
                except Exception:
                    body = {}
                eng.set_enforce(bool(body.get("enabled", True)))
            return JSONResponse({"enabled": eng.enforce, "mode": "enforce" if eng.enforce else "monitor"})

        @mcp.custom_route("/leash/api/sessions", methods=["GET"])
        async def sessions(request: Request):
            return JSONResponse([s.summary() for s in eng.sessions.values()])

        @mcp.custom_route("/leash/api/sessions/reset", methods=["POST"])
        async def sessions_reset(request: Request):
            n = len(eng.sessions)
            eng.sessions.clear()
            eng._emit(None, {"type": "mode", "sessions_reset": n, "enforce": eng.enforce})
            return JSONResponse({"reset": n})

        @mcp.custom_route("/leash/api/policy", methods=["GET"])
        async def policy(request: Request):
            return JSONResponse({"version": eng.version,
                                 "policies": [{"id": p.id, "when": p.when, "action": p.action}
                                              for p in eng.config.policies],
                                 "allow_domains": eng.config.allow_domains,
                                 **_consent_info(eng)})

        @mcp.custom_route("/leash/api/shadow", methods=["GET"])
        async def shadow_status(request: Request):
            if eng.shadow is None:
                return JSONResponse({"enabled": False, "status": "off", "live_version": eng.version,
                                     "error": "no shadow block in the config"})
            n = int(request.query_params.get("recent", 25))
            return JSONResponse(json.loads(json.dumps(eng.shadow.status_dict(n), default=str)))

        @mcp.custom_route("/leash/api/shadow/promote", methods=["POST"])
        async def shadow_promote(request: Request):
            try:
                body = await request.json()
            except Exception:
                body = {}
            by = str(body.get("by") or request.headers.get(USER_HEADER) or "dashboard")
            res = await asyncio.to_thread(eng.promote_shadow, by, bool(body.get("force")))
            code = 200 if res.get("promoted") else 409
            return JSONResponse(json.loads(json.dumps(res, default=str)), status_code=code)

        @mcp.custom_route("/leash/api/shadow/observations", methods=["POST"])
        async def shadow_observations(request: Request):
            """Import decisions from an offline replay (`leash shadow replay --push`) so gates have data."""
            sh = eng.shadow
            if sh is None or not sh.active:
                return JSONResponse({"error": "no shadow candidate is running"}, status_code=409)
            body = await request.json()
            lv, cv = body.get("live_version"), body.get("candidate_version")
            if lv != eng.version or cv != sh.candidate.version:
                return JSONResponse({"error": f"replay was for live {lv} / candidate {cv}, gateway runs live "
                                              f"{eng.version} / candidate {sh.candidate.version}"}, status_code=409)
            if body.get("reset"):
                sh.reset_counts()
            for i, o in enumerate(body.get("observations") or []):
                aid = f"replay-{i}" if o.get("approved") is not None else None
                sh.observe(live=o["live"], shadow=o["shadow"], tool=o.get("tool", "?"), session=o.get("session"),
                           label=o.get("label"), approval_id=aid, source="replay")
                if aid:
                    sh.on_approval(aid, bool(o["approved"]), o.get("label"))
            return JSONResponse({"imported": len(body.get("observations") or []), **{
                k: v for k, v in sh.status_dict(0).items() if k in ("counts", "gates_pass", "failing")}})

        @mcp.custom_route("/leash/api/manifest", methods=["GET"])
        async def manifest(request: Request):
            if not self.upstream_tools:
                try:
                    await self.mcp.list_tools()   # runs the middleware, which records upstream specs
                except Exception:
                    pass
            return JSONResponse(self.manifest_report())

        @mcp.custom_route("/leash/api/health", methods=["GET"])
        async def health(request: Request):
            return JSONResponse({"ok": True, "version": eng.version})

    def http_app(self):
        return self.mcp.http_app(
            path="/mcp",
            middleware=[ASGIMiddleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"],
                                       allow_headers=["*"], expose_headers=["*"])],
        )

    def run(self, host: str = "127.0.0.1", port: int = 8702):
        import uvicorn
        uvicorn.run(self.http_app(), host=host, port=port, log_level="warning")


def _consent_info(eng) -> dict:
    """Which consent backend the gateway reads ("ketch" or "mock"), plus the Ketch org/property."""
    c = getattr(eng, "consent", None)
    prov = getattr(c, "provider", "mock") if c is not None else "none"
    out = {"consent_provider": prov, "consent_label": getattr(eng, "consent_label", None)}
    if prov == "ketch":
        out["consent"] = {"provider": "ketch", "organization": c.org, "property": c.property,
                          "environment": c.environment, "jurisdiction": c.jurisdiction,
                          "purpose_map": dict(c.purpose_map), "url": "https://app.ketch.com"}
    else:
        out["consent"] = {"provider": prov, "url": getattr(c, "base", None)}
    return out


def wrap_stdio(command: list[str], config: dict | None = None):
    """Wrap a stdio MCP server with the default policy and serve Leash over stdio."""
    from importlib import resources
    if config is None:
        config = load_yaml(resources.files("leash") / "examples" / "leash.yaml")
        config = dict(config)
        config.pop("consent", None)
        config["audit"] = {"path": str(Path.home() / ".leash" / "wrap_audit.jsonl")}
    config["upstreams"] = {"wrapped": {"command": command[0], "args": command[1:]}}
    gw = LeashGateway(config, base_dir=Path.cwd())
    gw.mcp.run(transport="stdio", show_banner=False)
