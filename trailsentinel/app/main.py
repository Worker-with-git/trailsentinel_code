from __future__ import annotations

from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator, Literal

import httpx
from fastapi import Body, Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import text
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.exc import OperationalError

from ..notifications import (
    ALLOWED_ENV_PREFIXES,
    send_test_notification,
)
from ..store import db, schema
from ..worker import detector, replay as worker_replay
from . import (
    actors as actors_api,
    auth,
    llm as llm_api,
    queries,
    replay as replay_api,
    settings as settings_api,
)
from .config import AppConfig

__all__ = ["create_app"]

TRIAGE_STATUSES = ("open", "acknowledged", "resolved", "false_positive")
INCIDENT_MODES = ("strict", "sensitive", "all")
MAX_SUPPRESSION_DAYS = 365

class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(..., min_length=1, max_length=128)
    password: str = Field(..., min_length=1, max_length=512)

class IncidentPatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["open", "acknowledged", "resolved", "false_positive"] | None = None
    analyst_note: str | None = Field(default=None, max_length=4000)

class SuppressionCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    actor_pattern: str = Field(..., min_length=1, max_length=256)
    token_signature: str = Field(..., min_length=1, max_length=512)
    reason: str = Field(..., min_length=3, max_length=1000)
    expires_in_days: int | None = Field(default=None, ge=1, le=MAX_SUPPRESSION_DAYS)
    expires_at: datetime | None = None
    apply_to_open: bool = False

    @field_validator("actor_pattern", "token_signature", "reason")
    @classmethod
    def _strip_non_empty(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("поле не может быть пустым")
        return cleaned

class ReplayCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source_batch: str = Field(..., min_length=1, max_length=128)
    name: str | None = Field(default=None, max_length=200)
    include_background: bool = True
    background_limit: int = Field(
        default=worker_replay.DEFAULT_BACKGROUND_LIMIT,
        ge=0,
        le=worker_replay.MAX_BACKGROUND_LIMIT,
    )
    speed: float = Field(default=1.0, ge=worker_replay.MIN_SPEED, le=worker_replay.MAX_SPEED)
    mix_mode: Literal["interleaved", "chronological", "attacks_first"] = worker_replay.DEFAULT_MIX_MODE
    families: list[str] | None = None
    auto_start: bool = True

    @field_validator("source_batch")
    @classmethod
    def _strip_batch(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("source_batch не может быть пустым")
        return cleaned

class ReplayResumeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    speed: float | None = Field(default=None, ge=worker_replay.MIN_SPEED, le=worker_replay.MAX_SPEED)

class ReplayStepRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    count: int | None = Field(default=None, ge=1, le=replay_api.MAX_STEP_COUNT)

class ActorProfileCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    principal_key: str = Field(..., min_length=1, max_length=256)
    display_name: str | None = Field(default=None, max_length=160)
    entity_type: Literal["human", "service", "automation", "admin", "unknown"] = "unknown"
    criticality: Literal["critical", "high", "normal", "low"] = "normal"
    owner_team: str | None = Field(default=None, max_length=160)
    description: str | None = Field(default=None, max_length=4000)
    tags: list[str] = Field(default_factory=list, max_length=actors_api.MAX_TAGS)
    sensitivity_mode: Literal["inherit", "strict_005", "sensitive_01", "custom"] = "inherit"
    lstm_thr_override: float | None = Field(default=None, gt=0)
    markov_thr_override: float | None = Field(default=None, gt=0)
    tuning_reason: str | None = Field(default=None, max_length=1000)
    maintenance_until: datetime | None = None
    maintenance_reason: str | None = Field(default=None, max_length=1000)

    @field_validator("principal_key")
    @classmethod
    def _strip_pkey(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("principal_key не может быть пустым")
        return cleaned

class ActorProfilePatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    principal_key: str = Field(..., min_length=1, max_length=256)
    display_name: str | None = Field(default=None, max_length=160)
    entity_type: Literal["human", "service", "automation", "admin", "unknown"] | None = None
    criticality: Literal["critical", "high", "normal", "low"] | None = None
    owner_team: str | None = Field(default=None, max_length=160)
    description: str | None = Field(default=None, max_length=4000)
    tags: list[str] | None = Field(default=None, max_length=actors_api.MAX_TAGS)
    sensitivity_mode: Literal["inherit", "strict_005", "sensitive_01", "custom"] | None = None
    lstm_thr_override: float | None = Field(default=None, gt=0)
    markov_thr_override: float | None = Field(default=None, gt=0)
    tuning_reason: str | None = Field(default=None, max_length=1000)
    maintenance_until: datetime | None = None
    maintenance_reason: str | None = Field(default=None, max_length=1000)

    @field_validator("principal_key")
    @classmethod
    def _strip_pkey(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("principal_key не может быть пустым")
        return cleaned

class LlmAnalyzeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    force: bool = False
    profile: Literal["cloud-redacted", "local-detailed"] | None = None
    model: str | None = Field(default=None, min_length=1, max_length=96)

class LlmDraftSuppressionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    profile: Literal["cloud-redacted", "local-detailed"] | None = None
    model: str | None = Field(default=None, min_length=1, max_length=96)

class LlmActorSummaryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    principal_key: str = Field(..., min_length=1, max_length=256)
    dataset: str = Field(default=schema.DATASET_OWN, min_length=1, max_length=32)
    force: bool = False
    profile: Literal["cloud-redacted", "local-detailed"] | None = None
    model: str | None = Field(default=None, min_length=1, max_length=96)

    @field_validator("principal_key")
    @classmethod
    def _strip_actor_pkey(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("principal_key не может быть пустым")
        return cleaned

class LlmPeriodSummaryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    period: Literal["post_cut", "7d", "30d", "all"] = "post_cut"
    dataset: str = Field(default=schema.DATASET_OWN, min_length=1, max_length=32)
    force: bool = False
    profile: Literal["cloud-redacted", "local-detailed"] | None = None
    model: str | None = Field(default=None, min_length=1, max_length=96)

class LlmTestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    profile: Literal["cloud-redacted", "local-detailed"] | None = None
    model: str | None = Field(default=None, min_length=1, max_length=96)

class AppSettingsPatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ui_auto_refresh_seconds: int | None = None
    default_incident_mode: Literal["strict", "sensitive", "all"] | None = None
    default_llm_profile: str | None = None
    default_llm_model: str | None = Field(default=None, max_length=96)

class NotificationChannelCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(..., min_length=1, max_length=120)
    channel_type: Literal["telegram", "email", "webhook"]
    enabled: bool = True
    min_priority: Literal["high", "medium", "low"] = "high"
    notify_on_suppressed: bool = False
    cooldown_minutes: int = Field(default=5, ge=0, le=1440)
    max_per_hour: int = Field(default=20, ge=1, le=500)
    config: dict[str, Any] = Field(default_factory=dict)
    secret_ref: str | None = Field(default=None, max_length=128)
    secret_value: str | None = Field(default=None, max_length=512)

class NotificationChannelPatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str | None = Field(default=None, min_length=1, max_length=120)
    enabled: bool | None = None
    min_priority: Literal["high", "medium", "low"] | None = None
    notify_on_suppressed: bool | None = None
    cooldown_minutes: int | None = Field(default=None, ge=0, le=1440)
    max_per_hour: int | None = Field(default=None, ge=1, le=500)
    config: dict[str, Any] | None = None
    secret_ref: str | None = Field(default=None, max_length=128)
    secret_value: str | None = Field(default=None, max_length=512)
    clear_secret: bool = False

def _parse_optional_iso(value: str | None, *, field_name: str) -> datetime | None:
    if value is None or not value.strip():
        return None
    try:
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"некорректная дата ISO 8601 в параметре {field_name}",
        ) from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)

def _parse_csv_enum(
    values: list[str] | None,
    *,
    allowed: tuple[str, ...],
    field_name: str,
) -> list[str] | None:
    if not values:
        return None
    out: list[str] = []
    for raw in values:
        for part in raw.split(","):
            item = part.strip()
            if not item:
                continue
            if item not in allowed:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail=f"недопустимое значение {item!r} для {field_name}; разрешены: {', '.join(allowed)}",
                )
            if item not in out:
                out.append(item)
    return out or None

@contextmanager
def _read_conn(engine: Engine) -> Iterator[Connection]:
    with engine.connect() as conn:
        conn.execute(text("SET TRANSACTION READ ONLY"))
        try:
            yield conn
        finally:
            conn.rollback()

def _set_session_cookie(response: Response, config: AppConfig, token: str) -> None:
    response.set_cookie(
        key=config.cookie_name,
        value=token,
        max_age=int(config.session_ttl.total_seconds()),
        httponly=True,
        samesite="lax",
        secure=config.cookie_secure,
        path="/",
    )

def _clear_session_cookie(response: Response, config: AppConfig) -> None:
    response.delete_cookie(
        key=config.cookie_name,
        httponly=True,
        samesite="lax",
        secure=config.cookie_secure,
        path="/",
    )

def create_app(
    *,
    engine: Engine | None = None,
    config: AppConfig | None = None,
    llm_transport: httpx.BaseTransport | None = None,
    notification_transport: httpx.BaseTransport | None = None,
    smtp_factory: Any = None,
    webhook_resolver: Any = None,
    allow_private_webhooks: bool | None = None,
) -> FastAPI:
    cfg = config or AppConfig.from_env()
    owns_engine = engine is None
    db_engine = engine if engine is not None else db.make_engine()

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        try:
            yield
        finally:
            if owns_engine:
                db_engine.dispose()

    app = FastAPI(
        title="TrailSentinel API",
        version="0.1.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.state.engine = db_engine
    app.state.config = cfg

    @app.middleware("http")
    async def _security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    @app.exception_handler(OperationalError)
    async def _handle_db_down(_request: Request, _exc: OperationalError):
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"detail": "база данных временно недоступна"},
        )

    @app.exception_handler(queries.CursorError)
    async def _handle_cursor_error(_request: Request, exc: queries.CursorError):
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"detail": str(exc)},
        )

    def require_csrf(request: Request) -> None:
        err = auth.check_csrf_headers(request.headers, cfg)
        if err is not None:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=err)

    def require_session(request: Request) -> auth.SessionInfo:
        raw_token = request.cookies.get(cfg.cookie_name)
        with _read_conn(db_engine) as conn:
            sess = auth.authenticate_token(conn, raw_token)
        if sess is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="требуется вход в систему",
            )
        return sess

    @app.get("/api/health")
    def api_health():
        try:
            with _read_conn(db_engine) as conn:
                return queries.get_health(conn, cfg.worker_name)
        except OperationalError:
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={"status": "degraded", "db": "error", "worker_ready": False},
            )

    @app.post("/api/auth/login", dependencies=[Depends(require_csrf)])
    def api_login(body: LoginRequest, response: Response):
        with db_engine.begin() as conn:
            user = auth.authenticate_credentials(conn, body.username, body.password)
            if user is None:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="неверное имя пользователя или пароль",
                )
            token, sess_info = auth.create_session(conn, user, ttl=cfg.session_ttl)
        _set_session_cookie(response, cfg, token)
        return sess_info.to_public_dict()

    @app.post("/api/auth/logout", dependencies=[Depends(require_csrf)])
    def api_logout(request: Request, response: Response):
        raw_token = request.cookies.get(cfg.cookie_name)
        if raw_token:
            with db_engine.begin() as conn:
                auth.revoke_session_by_token(conn, raw_token)
        _clear_session_cookie(response, cfg)
        return {"status": "logged_out"}

    @app.post("/api/auth/logout-all", dependencies=[Depends(require_csrf)])
    def api_logout_all(
        response: Response,
        sess: auth.SessionInfo = Depends(require_session),
    ):
        with db_engine.begin() as conn:
            revoked = auth.revoke_user_sessions(conn, sess.user.id)
        _clear_session_cookie(response, cfg)
        return {"status": "logged_out_all", "revoked_sessions": revoked}

    @app.get("/api/auth/me")
    def api_me(sess: auth.SessionInfo = Depends(require_session)):
        return sess.to_public_dict()

    @app.get("/api/nav-counts")
    def api_nav_counts(_sess: auth.SessionInfo = Depends(require_session)):
        with _read_conn(db_engine) as conn:
            return settings_api.get_nav_counts(conn, worker_name=cfg.worker_name)

    @app.get("/api/status")
    def api_status(_sess: auth.SessionInfo = Depends(require_session)):
        with _read_conn(db_engine) as conn:
            doc = queries.get_status(conn, worker_name=cfg.worker_name, data_dir=cfg.data_dir)
        doc["llm"] = llm_api.public_llm_status(cfg.llm, probe_local=(llm_transport is None))
        return doc

    @app.get("/api/events")
    def api_list_events(
        _sess: auth.SessionInfo = Depends(require_session),
        dataset: str = Query(default=schema.DATASET_OWN),
        from_time: str | None = Query(default=None),
        to_time: str | None = Query(default=None),
        actor: str | None = Query(default=None, max_length=256),
        token: str | None = Query(default=None, max_length=256),
        event_source: str | None = Query(default=None, max_length=256),
        event_name: str | None = Query(default=None, max_length=256),
        aws_region: str | None = Query(default=None, max_length=64),
        has_error: bool | None = Query(default=None),
        error_code: str | None = Query(default=None, max_length=256),
        error_class: str | None = Query(default=None, max_length=64),
        read_only: bool | None = Query(default=None),
        session_id: str | None = Query(default=None, max_length=128),
        limit: int = Query(default=queries.DEFAULT_LIST_LIMIT, ge=1, le=queries.MAX_LIST_LIMIT),
        cursor: str | None = Query(default=None, max_length=512),
    ):
        dt_from = _parse_optional_iso(from_time, field_name="from_time")
        dt_to = _parse_optional_iso(to_time, field_name="to_time")
        with _read_conn(db_engine) as conn:
            return queries.list_events(
                conn,
                dataset=dataset,
                from_time=dt_from,
                to_time=dt_to,
                actor=actor,
                token=token,
                event_source=event_source,
                event_name=event_name,
                aws_region=aws_region,
                has_error=has_error,
                error_code=error_code,
                error_class=error_class,
                read_only=read_only,
                session_id=session_id,
                limit=limit,
                cursor=cursor,
            )

    @app.get("/api/events/{dataset}/{event_id}")
    def api_get_event(
        dataset: str,
        event_id: str,
        _sess: auth.SessionInfo = Depends(require_session),
    ):
        with _read_conn(db_engine) as conn:
            item = queries.get_event(conn, dataset=dataset, event_id=event_id)
        if item is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="событие не найдено")
        return item

    @app.get("/api/sessions")
    def api_list_sessions(
        _sess: auth.SessionInfo = Depends(require_session),
        dataset: str = Query(default=schema.DATASET_OWN),
        actor: str | None = Query(default=None, max_length=256),
        from_time: str | None = Query(default=None),
        to_time: str | None = Query(default=None),
        end_reason: Literal["gap", "cap", "open"] | None = Query(default=None),
        priority: Literal["high", "medium", "low", "none"] | None = Query(default=None),
        threshold_tier: Literal["strict_005", "sensitive_01", "rules_only", "normal"] | None = Query(default=None),
        r3_alert: bool | None = Query(default=None),
        r3_only: bool | None = Query(default=None),
        scored_only: bool | None = Query(default=None),
        has_incident: bool | None = Query(default=None),
        limit: int = Query(default=queries.DEFAULT_LIST_LIMIT, ge=1, le=queries.MAX_LIST_LIMIT),
        cursor: str | None = Query(default=None, max_length=512),
    ):
        dt_from = _parse_optional_iso(from_time, field_name="from_time")
        dt_to = _parse_optional_iso(to_time, field_name="to_time")
        with _read_conn(db_engine) as conn:
            return queries.list_sessions(
                conn,
                worker_name=cfg.worker_name,
                dataset=dataset,
                actor=actor,
                from_time=dt_from,
                to_time=dt_to,
                end_reason=end_reason,
                priority=priority,
                threshold_tier=threshold_tier,
                r3_alert=r3_alert,
                r3_only=r3_only,
                scored_only=scored_only,
                has_incident=has_incident,
                limit=limit,
                cursor=cursor,
            )

    @app.get("/api/sessions/{session_id}")
    def api_get_session(
        session_id: str,
        _sess: auth.SessionInfo = Depends(require_session),
        events_limit: int = Query(
            default=queries.DEFAULT_SESSION_EVENTS_LIMIT,
            ge=1,
            le=queries.MAX_SESSION_EVENTS_LIMIT,
        ),
    ):
        with _read_conn(db_engine) as conn:
            item = queries.get_session(
                conn,
                session_id=session_id,
                worker_name=cfg.worker_name,
                events_limit=events_limit,
            )
        if item is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="сессия не найдена")
        return item

    @app.get("/api/incidents")
    def api_list_incidents(
        _sess: auth.SessionInfo = Depends(require_session),
        dataset: str = Query(default=schema.DATASET_OWN),
        mode: Literal["strict", "sensitive", "all"] = Query(default="all"),
        priority: list[str] | None = Query(default=None),
        status_filter: list[str] | None = Query(default=None, alias="status"),
        actor: str | None = Query(default=None, max_length=256),
        from_time: str | None = Query(default=None),
        to_time: str | None = Query(default=None),
        grouped: bool = Query(default=False),
        limit: int = Query(default=queries.DEFAULT_LIST_LIMIT, ge=1, le=queries.MAX_LIST_LIMIT),
        offset: int = Query(default=0, ge=0),
    ):
        priorities = _parse_csv_enum(priority, allowed=schema.PRIORITIES, field_name="priority")
        statuses = _parse_csv_enum(status_filter, allowed=schema.INCIDENT_STATUSES, field_name="status")
        dt_from = _parse_optional_iso(from_time, field_name="from_time")
        dt_to = _parse_optional_iso(to_time, field_name="to_time")
        with _read_conn(db_engine) as conn:
            return queries.list_incidents(
                conn,
                worker_name=cfg.worker_name,
                dataset=dataset,
                mode=mode,
                priorities=priorities,
                statuses=statuses,
                actor=actor,
                from_time=dt_from,
                to_time=dt_to,
                grouped=grouped,
                limit=limit,
                offset=offset,
            )

    @app.get("/api/incidents/{incident_id}")
    def api_get_incident(
        incident_id: int,
        _sess: auth.SessionInfo = Depends(require_session),
    ):
        if incident_id < 1:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="инцидент не найден")
        with _read_conn(db_engine) as conn:
            item = queries.get_incident(conn, incident_id=incident_id)
        if item is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="инцидент не найден")
        return item

    @app.patch("/api/incidents/{incident_id}", dependencies=[Depends(require_csrf)])
    def api_patch_incident(
        incident_id: int,
        body: IncidentPatchRequest,
        sess: auth.SessionInfo = Depends(require_session),
    ):
        if incident_id < 1:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="инцидент не найден")
        note_provided = "analyst_note" in body.model_fields_set
        if body.status is None and not note_provided:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="укажите status и/или analyst_note",
            )
        with db_engine.begin() as conn:
            item = queries.patch_incident(
                conn,
                incident_id=incident_id,
                user_id=sess.user.id,
                status=body.status,
                analyst_note=body.analyst_note,
                note_provided=note_provided,
            )
        if item is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="инцидент не найден")
        return item

    @app.get("/api/suppressions")
    def api_list_suppressions(
        _sess: auth.SessionInfo = Depends(require_session),
        active_only: bool = Query(default=False),
    ):
        with _read_conn(db_engine) as conn:
            return queries.list_suppressions(conn, active_only=active_only)

    @app.post(
        "/api/suppressions",
        status_code=status.HTTP_201_CREATED,
        dependencies=[Depends(require_csrf)],
    )
    def api_create_suppression(
        body: SuppressionCreateRequest,
        sess: auth.SessionInfo = Depends(require_session),
    ):
        now = datetime.now(timezone.utc)
        if body.expires_at is not None and body.expires_in_days is not None:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="укажите либо expires_at, либо expires_in_days",
            )
        if body.expires_at is not None:
            exp = body.expires_at
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            exp = exp.astimezone(timezone.utc)
            if exp <= now:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail="срок действия правила (expires_at) должен быть в будущем",
                )
            if exp > now + timedelta(days=MAX_SUPPRESSION_DAYS):
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail=f"максимальный срок действия правила — {MAX_SUPPRESSION_DAYS} дн.",
                )
        else:
            days = body.expires_in_days if body.expires_in_days is not None else 30
            exp = now + timedelta(days=days)

        with db_engine.begin() as conn:
            item, suppressed_existing = queries.create_suppression(
                conn,
                actor_pattern=body.actor_pattern,
                token_signature=body.token_signature,
                reason=body.reason,
                expires_at=exp,
                user_id=sess.user.id,
                apply_to_open=body.apply_to_open,
            )
        return {**item, "suppressed_existing": suppressed_existing}

    @app.delete("/api/suppressions/{rule_id}", dependencies=[Depends(require_csrf)])
    def api_deactivate_suppression(
        rule_id: int,
        sess: auth.SessionInfo = Depends(require_session),
    ):
        if rule_id < 1:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="правило подавления не найдено")
        with db_engine.begin() as conn:
            item = queries.deactivate_suppression(conn, rule_id=rule_id, user_id=sess.user.id)
        if item is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="правило подавления не найдено")
        return item

    @app.get("/api/actors")
    def api_list_actors(
        _sess: auth.SessionInfo = Depends(require_session),
        dataset: str = Query(default=schema.DATASET_OWN),
        search: str | None = Query(default=None, max_length=256),
        scope: Literal["evaluated", "with_incidents", "configured", "all"] = Query(default="evaluated"),
        entity_type: Literal["human", "service", "automation", "admin", "unknown"] | None = Query(default=None),
        criticality: Literal["critical", "high", "normal", "low"] | None = Query(default=None),
        sensitivity_mode: Literal["inherit", "strict_005", "sensitive_01", "custom"] | None = Query(default=None),
        limit: int = Query(default=actors_api.DEFAULT_ACTORS_LIMIT, ge=1, le=actors_api.MAX_ACTORS_LIMIT),
        offset: int = Query(default=0, ge=0),
    ):
        with _read_conn(db_engine) as conn:
            return actors_api.list_actors(
                conn,
                worker_name=cfg.worker_name,
                dataset=dataset,
                search=search,
                scope=scope,
                entity_type=entity_type,
                criticality=criticality,
                sensitivity_mode=sensitivity_mode,
                limit=limit,
                offset=offset,
            )

    @app.get("/api/actors/detail")
    def api_get_actor_detail(
        principal_key: str = Query(..., min_length=1, max_length=256),
        dataset: str = Query(default=schema.DATASET_OWN),
        sessions_limit: int = Query(default=20, ge=1, le=100),
        incidents_limit: int = Query(default=25, ge=1, le=100),
        _sess: auth.SessionInfo = Depends(require_session),
    ):
        with _read_conn(db_engine) as conn:
            item = actors_api.get_actor_detail(
                conn,
                principal_key=principal_key,
                worker_name=cfg.worker_name,
                dataset=dataset,
                sessions_limit=sessions_limit,
                incidents_limit=incidents_limit,
            )
        if item is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="субъект не найден")
        return item

    @app.post(
        "/api/actors",
        status_code=status.HTTP_201_CREATED,
        dependencies=[Depends(require_csrf)],
    )
    def api_create_actor_profile(
        body: ActorProfileCreateRequest,
        sess: auth.SessionInfo = Depends(require_session),
    ):
        maint = body.maintenance_until
        if maint is not None:
            if maint.tzinfo is None:
                maint = maint.replace(tzinfo=timezone.utc)
            maint = maint.astimezone(timezone.utc)
        try:
            with db_engine.begin() as conn:
                return actors_api.create_actor_profile(
                    conn,
                    principal_key=body.principal_key,
                    user_id=sess.user.id,
                    display_name=body.display_name,
                    entity_type=body.entity_type,
                    criticality=body.criticality,
                    owner_team=body.owner_team,
                    description=body.description,
                    tags=body.tags,
                    sensitivity_mode=body.sensitivity_mode,
                    lstm_thr_override=body.lstm_thr_override,
                    markov_thr_override=body.markov_thr_override,
                    tuning_reason=body.tuning_reason,
                    maintenance_until=maint,
                    maintenance_reason=body.maintenance_reason,
                )
        except actors_api.ActorProfileConflictError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
        except actors_api.ActorProfileValidationError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc

    @app.patch("/api/actors/profile", dependencies=[Depends(require_csrf)])
    def api_patch_actor_profile(
        body: ActorProfilePatchRequest,
        sess: auth.SessionInfo = Depends(require_session),
    ):
        fields: dict[str, Any] = {}
        for name in body.model_fields_set:
            if name == "principal_key":
                continue
            val = getattr(body, name)
            if name == "maintenance_until" and isinstance(val, datetime):
                if val.tzinfo is None:
                    val = val.replace(tzinfo=timezone.utc)
                val = val.astimezone(timezone.utc)
            fields[name] = val
        if not fields:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="укажите хотя бы одно поле для обновления профиля субъекта",
            )
        try:
            with db_engine.begin() as conn:
                return actors_api.upsert_actor_profile(
                    conn,
                    principal_key=body.principal_key,
                    user_id=sess.user.id,
                    fields=fields,
                )
        except actors_api.ActorProfileValidationError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc

    @app.delete("/api/actors/profile", dependencies=[Depends(require_csrf)])
    def api_delete_actor_profile(
        principal_key: str = Query(..., min_length=1, max_length=256),
        _sess: auth.SessionInfo = Depends(require_session),
    ):
        with db_engine.begin() as conn:
            deleted = actors_api.delete_actor_profile(conn, principal_key=principal_key)
        if not deleted:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="пользовательский профиль субъекта не найден")
        return {"deleted": True, "principal_key": principal_key}

    @app.get("/api/replay/sources")
    def api_replay_sources(_sess: auth.SessionInfo = Depends(require_session)):
        with _read_conn(db_engine) as conn:
            return replay_api.get_sources(
                conn,
                data_dir=cfg.data_dir,
                worker_name=cfg.worker_name,
            )

    @app.post(
        "/api/replay/runs",
        status_code=status.HTTP_201_CREATED,
        dependencies=[Depends(require_csrf)],
    )
    def api_replay_create_run(
        body: ReplayCreateRequest,
        sess: auth.SessionInfo = Depends(require_session),
    ):
        try:
            with db_engine.begin() as conn:
                return replay_api.create_run(
                    conn,
                    data_dir=cfg.data_dir,
                    worker_name=cfg.worker_name,
                    user_id=sess.user.id,
                    source_batch=body.source_batch,
                    name=body.name,
                    include_background=body.include_background,
                    background_limit=body.background_limit,
                    speed=body.speed,
                    mix_mode=body.mix_mode,
                    families=body.families,
                    auto_start=body.auto_start,
                )
        except worker_replay.ReplayNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
        except worker_replay.ReplayValidationError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc

    @app.get("/api/replay/runs")
    def api_replay_list_runs(
        _sess: auth.SessionInfo = Depends(require_session),
        limit: int = Query(default=replay_api.DEFAULT_RUNS_LIMIT, ge=1, le=replay_api.MAX_RUNS_LIMIT),
        offset: int = Query(default=0, ge=0),
    ):
        with _read_conn(db_engine) as conn:
            return replay_api.list_runs(conn, limit=limit, offset=offset)

    @app.get("/api/replay/runs/{run_id}")
    def api_replay_get_run(
        run_id: int,
        _sess: auth.SessionInfo = Depends(require_session),
        item_status: Literal["all", "pending", "scored", "skipped"] = Query(default="all"),
        only_alerts: bool = Query(default=False),
        limit: int = Query(default=replay_api.DEFAULT_ITEMS_LIMIT, ge=1, le=replay_api.MAX_ITEMS_LIMIT),
        offset: int = Query(default=0, ge=0),
    ):
        if run_id < 1:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="прогон replay не найден")
        with _read_conn(db_engine) as conn:
            item = replay_api.get_run(
                conn,
                run_id=run_id,
                item_status=item_status,
                only_alerts=only_alerts,
                limit=limit,
                offset=offset,
            )
        if item is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="прогон replay не найден")
        return item

    @app.post("/api/replay/runs/{run_id}/pause", dependencies=[Depends(require_csrf)])
    def api_replay_pause_run(
        run_id: int,
        _sess: auth.SessionInfo = Depends(require_session),
    ):
        if run_id < 1:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="прогон replay не найден")
        try:
            with db_engine.begin() as conn:
                item = replay_api.pause_run(conn, run_id=run_id)
        except replay_api.ReplayStateConflictError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
        if item is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="прогон replay не найден")
        return item

    @app.post("/api/replay/runs/{run_id}/resume", dependencies=[Depends(require_csrf)])
    def api_replay_resume_run(
        run_id: int,
        body: ReplayResumeRequest | None = Body(default=None),
        _sess: auth.SessionInfo = Depends(require_session),
    ):
        if run_id < 1:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="прогон replay не найден")
        try:
            with db_engine.begin() as conn:
                item = replay_api.resume_run(
                    conn,
                    run_id=run_id,
                    speed=body.speed if body is not None else None,
                )
        except replay_api.ReplayStateConflictError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
        except worker_replay.ReplayValidationError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
        if item is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="прогон replay не найден")
        return item

    @app.post("/api/replay/runs/{run_id}/step", dependencies=[Depends(require_csrf)])
    def api_replay_step_run(
        run_id: int,
        count: int | None = Query(default=None, ge=1, le=replay_api.MAX_STEP_COUNT),
        body: ReplayStepRequest | None = Body(default=None),
        _sess: auth.SessionInfo = Depends(require_session),
    ):
        if run_id < 1:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="прогон replay не найден")
        step_count = body.count if (body is not None and body.count is not None) else (count if count is not None else 1)
        try:
            with db_engine.begin() as conn:
                item = replay_api.step_run(conn, run_id=run_id, count=step_count)
        except replay_api.ReplayStateConflictError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
        except worker_replay.ReplayValidationError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
        if item is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="прогон replay не найден")
        return item

    @app.post("/api/replay/runs/{run_id}/stop", dependencies=[Depends(require_csrf)])
    def api_replay_stop_run(
        run_id: int,
        _sess: auth.SessionInfo = Depends(require_session),
    ):
        if run_id < 1:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="прогон replay не найден")
        with db_engine.begin() as conn:
            item = replay_api.stop_run(conn, run_id=run_id)
        if item is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="прогон replay не найден")
        return item

    @app.delete("/api/replay/runs/{run_id}", dependencies=[Depends(require_csrf)])
    def api_replay_delete_run(
        run_id: int,
        _sess: auth.SessionInfo = Depends(require_session),
    ):
        if run_id < 1:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="прогон replay не найден")
        with db_engine.begin() as conn:
            deleted = replay_api.delete_run(conn, run_id=run_id)
        if not deleted:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="прогон replay не найден")
        return {"deleted": True, "id": run_id}

    def _raise_llm_http(exc: Exception) -> None:
        if isinstance(exc, llm_api.LlmDisabledError):
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc
        if isinstance(exc, llm_api.LlmConfigPolicyError):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
        if isinstance(exc, llm_api.LlmNotFoundError):
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
        if isinstance(exc, llm_api.LlmValidationError):
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
        if isinstance(exc, llm_api.LlmProviderError):
            raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc
        raise exc

    def _resolve_llm_cfg(profile: str | None, model: str | None):
        clean_model = llm_api.validate_model_name(model)
        return cfg.llm.for_profile(profile, model=clean_model)

    @app.get("/api/incidents/{incident_id}/llm-analyses")
    def api_list_incident_llm_analyses(
        incident_id: int,
        _sess: auth.SessionInfo = Depends(require_session),
    ):
        if incident_id < 1:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="инцидент не найден")
        with _read_conn(db_engine) as conn:
            res = llm_api.list_incident_analyses(conn, incident_id=incident_id)
        if res is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="инцидент не найден")
        return {**res, "llm": llm_api.public_llm_status(cfg.llm, probe_local=(llm_transport is None))}

    @app.post("/api/incidents/{incident_id}/llm-analyze", dependencies=[Depends(require_csrf)])
    def api_analyze_incident_llm(
        incident_id: int,
        body: LlmAnalyzeRequest | None = Body(default=None),
        sess: auth.SessionInfo = Depends(require_session),
    ):
        if incident_id < 1:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="инцидент не найден")
        try:
            eff_cfg = _resolve_llm_cfg(
                body.profile if body is not None else None,
                body.model if body is not None else None,
            )
            return llm_api.run_incident_analysis(
                db_engine,
                incident_id=incident_id,
                user_id=sess.user.id,
                cfg=eff_cfg,
                force=bool(body.force) if body is not None else False,
                transport=llm_transport,
            )
        except (llm_api.LlmError, llm_api.LlmValidationError) as exc:
            _raise_llm_http(exc)

    @app.post("/api/incidents/{incident_id}/llm-draft-suppression", dependencies=[Depends(require_csrf)])
    def api_draft_suppression_llm(
        incident_id: int,
        body: LlmDraftSuppressionRequest | None = Body(default=None),
        _sess: auth.SessionInfo = Depends(require_session),
    ):
        if incident_id < 1:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="инцидент не найден")
        try:
            eff_cfg = _resolve_llm_cfg(
                body.profile if body is not None else None,
                body.model if body is not None else None,
            )
            return llm_api.run_draft_suppression(
                db_engine,
                incident_id=incident_id,
                cfg=eff_cfg,
                transport=llm_transport,
            )
        except (llm_api.LlmError, llm_api.LlmValidationError) as exc:
            _raise_llm_http(exc)

    @app.get("/api/actors/llm-summary")
    def api_get_actor_llm_summaries(
        principal_key: str = Query(..., min_length=1, max_length=256),
        _sess: auth.SessionInfo = Depends(require_session),
    ):
        canonical = detector.canonical_principal(principal_key)
        with _read_conn(db_engine) as conn:
            res = llm_api.list_reports(conn, report_type="actor_summary", target_key=canonical)
        return {**res, "llm": llm_api.public_llm_status(cfg.llm, probe_local=(llm_transport is None))}

    @app.post("/api/actors/llm-summary", dependencies=[Depends(require_csrf)])
    def api_create_actor_llm_summary(
        body: LlmActorSummaryRequest,
        sess: auth.SessionInfo = Depends(require_session),
    ):
        try:
            eff_cfg = _resolve_llm_cfg(body.profile, body.model)
            return llm_api.run_actor_summary(
                db_engine,
                principal_key=body.principal_key,
                worker_name=cfg.worker_name,
                dataset=body.dataset,
                user_id=sess.user.id,
                cfg=eff_cfg,
                force=body.force,
                transport=llm_transport,
            )
        except (llm_api.LlmError, llm_api.LlmValidationError) as exc:
            _raise_llm_http(exc)

    @app.get("/api/status/llm-summary")
    def api_get_period_llm_summaries(
        period: Literal["post_cut", "7d", "30d", "all"] = Query(default="post_cut"),
        dataset: str = Query(default=schema.DATASET_OWN),
        _sess: auth.SessionInfo = Depends(require_session),
    ):
        target_key = f"{dataset}:{period}"
        with _read_conn(db_engine) as conn:
            res = llm_api.list_reports(conn, report_type="period_summary", target_key=target_key)
        return {**res, "llm": llm_api.public_llm_status(cfg.llm, probe_local=(llm_transport is None))}

    @app.post("/api/status/llm-summary", dependencies=[Depends(require_csrf)])
    def api_create_period_llm_summary(
        body: LlmPeriodSummaryRequest,
        sess: auth.SessionInfo = Depends(require_session),
    ):
        try:
            eff_cfg = _resolve_llm_cfg(body.profile, body.model)
            return llm_api.run_period_summary(
                db_engine,
                worker_name=cfg.worker_name,
                data_dir=cfg.data_dir,
                period=body.period,
                dataset=body.dataset,
                user_id=sess.user.id,
                cfg=eff_cfg,
                force=body.force,
                transport=llm_transport,
            )
        except (llm_api.LlmError, llm_api.LlmValidationError) as exc:
            _raise_llm_http(exc)

    @app.post("/api/llm/test", dependencies=[Depends(require_csrf)])
    def api_test_llm(
        body: LlmTestRequest | None = Body(default=None),
        _sess: auth.SessionInfo = Depends(require_session),
    ):
        try:
            eff_cfg = _resolve_llm_cfg(
                body.profile if body is not None else None,
                body.model if body is not None else None,
            )
            return llm_api.test_llm_connection(eff_cfg, transport=llm_transport)
        except (llm_api.LlmError, llm_api.LlmValidationError) as exc:
            _raise_llm_http(exc)

    def _effective_allow_private_webhooks() -> bool:
        if allow_private_webhooks is not None:
            return allow_private_webhooks
        from ..notifications.dispatch import allow_private_webhooks_from_env

        return allow_private_webhooks_from_env()

    @app.get("/api/settings")
    def api_get_settings(_sess: auth.SessionInfo = Depends(require_session)):
        with _read_conn(db_engine) as conn:
            app_cfg = settings_api.get_app_settings(conn)
            channels = settings_api.list_channels(conn)
            deliveries = settings_api.list_deliveries(conn, limit=50)
            users = settings_api.list_users_public(conn)
            worker = queries.get_health(conn, cfg.worker_name)
        return {
            "settings": app_cfg,
            "channels": channels,
            "deliveries": deliveries,
            "users": users,
            "worker": worker,
            "sync": settings_api.read_sync_pipeline_status(cfg.data_dir),
            "llm": llm_api.public_llm_status(cfg.llm, probe_local=(llm_transport is None)),
            "allowed_env_prefixes": list(ALLOWED_ENV_PREFIXES),
        }

    @app.patch("/api/settings", dependencies=[Depends(require_csrf)])
    def api_patch_settings(
        body: AppSettingsPatchRequest,
        sess: auth.SessionInfo = Depends(require_session),
    ):
        patch_data = body.model_dump(exclude_unset=True)
        try:
            with db_engine.begin() as conn:
                updated = settings_api.patch_app_settings(conn, patch_data, user_id=sess.user.id)
        except settings_api.SettingsValidationError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
        return {"settings": updated}

    @app.get("/api/notifications/channels")
    def api_list_notification_channels(_sess: auth.SessionInfo = Depends(require_session)):
        with _read_conn(db_engine) as conn:
            return {"items": settings_api.list_channels(conn)}

    @app.post("/api/notifications/channels", status_code=status.HTTP_201_CREATED, dependencies=[Depends(require_csrf)])
    def api_create_notification_channel(
        body: NotificationChannelCreateRequest,
        sess: auth.SessionInfo = Depends(require_session),
    ):
        try:
            with db_engine.begin() as conn:
                item = settings_api.create_channel(
                    conn,
                    name=body.name,
                    channel_type=body.channel_type,
                    enabled=body.enabled,
                    min_priority=body.min_priority,
                    notify_on_suppressed=body.notify_on_suppressed,
                    cooldown_minutes=body.cooldown_minutes,
                    max_per_hour=body.max_per_hour,
                    config=body.config,
                    secret_ref=body.secret_ref,
                    secret_value=body.secret_value,
                    user_id=sess.user.id,
                    allow_private_webhooks=_effective_allow_private_webhooks(),
                    resolver=webhook_resolver,
                )
        except settings_api.SettingsConflictError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
        except settings_api.SettingsValidationError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
        return item

    @app.patch("/api/notifications/channels/{channel_id}", dependencies=[Depends(require_csrf)])
    def api_patch_notification_channel(
        channel_id: int,
        body: NotificationChannelPatchRequest,
        sess: auth.SessionInfo = Depends(require_session),
    ):
        if channel_id < 1:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="канал не найден")
        patch_data = body.model_dump(exclude_unset=True)
        try:
            with db_engine.begin() as conn:
                item = settings_api.patch_channel(
                    conn,
                    channel_id,
                    patch=patch_data,
                    user_id=sess.user.id,
                    allow_private_webhooks=_effective_allow_private_webhooks(),
                    resolver=webhook_resolver,
                )
        except settings_api.SettingsConflictError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
        except settings_api.SettingsValidationError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
        if item is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="канал не найден")
        return item

    @app.delete("/api/notifications/channels/{channel_id}", dependencies=[Depends(require_csrf)])
    def api_delete_notification_channel(
        channel_id: int,
        _sess: auth.SessionInfo = Depends(require_session),
    ):
        if channel_id < 1:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="канал не найден")
        with db_engine.begin() as conn:
            deleted = settings_api.delete_channel(conn, channel_id)
        if not deleted:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="канал не найден")
        return {"deleted": True, "id": channel_id}

    @app.post("/api/notifications/channels/{channel_id}/test", dependencies=[Depends(require_csrf)])
    def api_test_notification_channel(
        channel_id: int,
        _sess: auth.SessionInfo = Depends(require_session),
    ):
        if channel_id < 1:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="канал не найден")
        res = send_test_notification(
            db_engine,
            channel_id,
            allow_private_webhooks=_effective_allow_private_webhooks(),
            transport=notification_transport,
            smtp_factory=smtp_factory,
            resolver=webhook_resolver,
        )
        if res is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="канал не найден")
        return res

    @app.get("/api/notifications/deliveries")
    def api_list_notification_deliveries(
        _sess: auth.SessionInfo = Depends(require_session),
        channel_id: int | None = Query(default=None, ge=1),
        limit: int = Query(default=50, ge=1, le=200),
    ):
        with _read_conn(db_engine) as conn:
            return {"items": settings_api.list_deliveries(conn, channel_id=channel_id, limit=limit)}

    @app.api_route("/api/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
    def api_not_found(path: str):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="маршрут API не найден")

    dist_dir = Path(cfg.web_dist_dir).resolve()
    index_html = dist_dir / "index.html"
    if index_html.is_file():
        @app.get("/{full_path:path}", include_in_schema=False)
        def serve_spa(full_path: str):
            candidate = (dist_dir / full_path).resolve()
            if full_path and candidate.is_file() and dist_dir in candidate.parents:
                return FileResponse(candidate)
            return FileResponse(index_html)

    return app
