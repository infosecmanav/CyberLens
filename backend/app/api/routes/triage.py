"""Authenticated local triage. A deployment hosts one invited workspace."""

from copy import deepcopy
from hashlib import sha256
from typing import Any, Literal
from uuid import UUID

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import defer
from sqlalchemy.sql.elements import ColumnElement

from app.api.dependencies import AdminUser, CurrentUser, DatabaseSession
from app.models import ReviewEvent, Ticket, User
from app.models.enums import UserRole
from app.operations import emit_audit
from app.triage.articles import publisher, read_article
from app.triage.documents import parse_document
from app.triage.providers import eligible
from app.triage.samples import SAMPLES
from app.triage.scoring import DEMO_SKILL, analyze
from app.triage.verification import VerificationRequest, review

router = APIRouter(prefix="/triage", tags=["incident triage"])
Record = dict[str, Any]


class Intake(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    title: str = Field(min_length=1, max_length=160)
    kind: Literal["Incident", "Report"] = "Incident"
    priority: Literal["P1", "P2", "P3", "P4", "—"] = "P3"
    reference: str = Field(default="", max_length=80)
    original: str = Field(min_length=1, max_length=50000)
    shared: bool = False


class Decision(BaseModel):
    revision: int
    action: Literal[
        "Escalate", "Investigate", "False positive", "Close benign", "Reviewed", "Reopen"
    ]
    note: str = Field(min_length=1, max_length=600)


class Lookup(BaseModel):
    revision: int
    index: int = Field(ge=0)
    additional: list[int] = Field(default_factory=list, max_length=4)
    confirmed: bool = False


class Grant(BaseModel):
    role: Literal["ANALYST", "HUNTER", "VIEWER"]
    enabled: bool


def member(user: User) -> bool:
    return user.role == UserRole.ADMIN or user.workspace_member


def writable(user: User) -> None:
    if user.role == UserRole.VIEWER:
        raise HTTPException(403, "Read-only role")


def scope(user: User) -> ColumnElement[bool]:
    own = Ticket.owner_id == user.id
    return or_(own, Ticket.shared.is_(True)) if member(user) else own


async def get_ticket(
    session: AsyncSession, user: User, key: UUID, revision: int | None = None
) -> Ticket:
    ticket = await session.scalar(
        select(Ticket)
        .where(Ticket.id == key, scope(user))
        .execution_options(populate_existing=True)
    )
    if ticket is None:
        raise HTTPException(404, "Ticket not found")
    if revision is not None and ticket.revision != revision:
        raise HTTPException(409, "Review changed. Reload before continuing.")
    return ticket


def compact(t: Ticket) -> Record:
    a = t.assessment
    return dict(
        id=t.id,
        kind=t.kind,
        mode=t.mode,
        title=t.title,
        priority=t.priority,
        reference=t.reference,
        decision=t.decision,
        shared=t.shared,
        created=t.created_at,
        updated=t.updated_at,
        revision=t.revision,
        verdict=a["verdict"],
        score=a["score"],
        indicators=[
            dict(
                type=r["type"],
                value=r["value"],
                score=r["score"],
                network=r.get("network"),
                asn=r.get("asn"),
            )
            for r in a["rows"]
        ],
        techniques=a["techniques"],
        links=a["links"],
    )


async def detail(session: AsyncSession, t: Ticket, user: User, request: Request) -> Record:
    history = (
        await session.execute(
            select(ReviewEvent, User.display_name)
            .options(defer(ReviewEvent.snapshot))
            .join(User, ReviewEvent.actor_id == User.id)
            .where(ReviewEvent.ticket_id == t.id)
            .order_by(ReviewEvent.revision.desc())
        )
    ).all()
    settings = request.app.state.settings
    providers = request.app.state.passive
    allowed = (
        settings.triage_live_enabled
        and t.mode != "Demo"
        and member(user)
        and user.role != UserRole.VIEWER
    )
    plan = [
        providers.sources(row) if allowed and eligible(row, settings) else []
        for row in t.assessment["rows"]
    ]
    return dict(
        **compact(t),
        original=t.original,
        assessment=t.assessment,
        plan=plan,
        history=[
            dict(
                actor=name,
                action=e.action,
                note=e.note,
                revision=e.revision,
                created=e.created_at,
                snapshot=e.action
                in {
                    "Submitted",
                    "Lookup",
                    "Skill enabled",
                    "Skill disabled",
                    "Context verified",
                    "Context removed",
                },
            )
            for e, name in history
        ],
    )


def event(
    session: AsyncSession,
    t: Ticket,
    user: User,
    action: str,
    note: str = "",
    snapshot: bool = False,
) -> None:
    session.add(
        ReviewEvent(
            ticket_id=t.id,
            actor_id=user.id,
            action=action,
            note=note,
            revision=t.revision,
            snapshot=t.assessment if snapshot else None,
        )
    )
    emit_audit(
        session,
        actor_id=user.id,
        action="TRIAGE_" + action.upper().replace(" ", "_"),
        object_type="triage",
        object_id=t.id,
        details={"revision": t.revision, "mode": t.mode},
    )


async def commit(session: AsyncSession) -> None:
    try:
        await session.commit()
    except IntegrityError:
        await session.rollback()
        raise HTTPException(409, "Concurrent change. Reload the queue and retry.") from None


async def add(
    session: AsyncSession,
    user: User,
    payload: Intake,
    sample: str | None = None,
) -> tuple[Ticket, bool]:
    if payload.shared and not member(user):
        raise HTTPException(403, "Workspace membership required")
    mode = "Demo" if sample else "Local"
    for value in (payload.original, payload.title, payload.reference):
        if "\x00" in value:
            raise HTTPException(422, "Remove null characters.")
    identity = [mode, payload.kind, payload.reference, payload.original.replace("\r\n", "\n")]
    fingerprint = sha256("\x00".join(identity).encode()).hexdigest()
    current = await session.scalar(
        select(Ticket).where(Ticket.owner_id == user.id, Ticket.fingerprint == fingerprint)
    )
    if current:
        return current, True
    try:
        assessment = analyze(payload.original, sample)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    ticket = Ticket(
        **payload.model_dump(),
        mode=mode,
        owner_id=user.id,
        fingerprint=fingerprint,
        assessment=assessment,
    )
    session.add(ticket)
    try:
        await session.flush()
    except IntegrityError:
        await session.rollback()
        raise HTTPException(409, "Concurrent submission. Reload the queue.") from None
    event(session, ticket, user, "Submitted", snapshot=True)
    return ticket, False


class Article(BaseModel):
    url: str = Field(min_length=12, max_length=500)


@router.post("/article")
async def article(
    payload: Article, request: Request, user: CurrentUser, session: DatabaseSession
) -> Record:
    writable(user)
    if not member(user) or not request.app.state.settings.triage_live_enabled:
        raise HTTPException(403, "Public article import is disabled.")
    host = publisher(payload.url)
    text = await read_article(payload.url)
    emit_audit(
        session, actor_id=user.id, action="TRIAGE_ARTICLE", object_type="publisher", object_id=host
    )
    await commit(session)
    return {"text": text, "publisher": host}


@router.post("/documents/{suffix}")
async def document(suffix: str, request: Request, user: CurrentUser) -> Record:
    writable(user)
    return {"text": await parse_document(request, suffix)}


@router.get("/members")
async def members(session: DatabaseSession, admin: AdminUser) -> list[Record]:
    users = await session.scalars(
        select(User).where(User.role != UserRole.ADMIN).order_by(User.email)
    )
    return [dict(id=u.id, email=u.email, role=u.role, enabled=u.workspace_member) for u in users]


@router.put("/members/{key}")
async def grant(key: UUID, payload: Grant, session: DatabaseSession, admin: AdminUser) -> Record:
    target = await session.get(User, key)
    if target is None or target.role == UserRole.ADMIN:
        raise HTTPException(404, "Account not found")
    target.role = UserRole(payload.role)
    target.workspace_member = payload.enabled
    emit_audit(
        session,
        actor_id=admin.id,
        action="TRIAGE_ACCESS",
        object_type="user",
        object_id=key,
        details=payload.model_dump(),
    )
    await commit(session)
    return {"updated": True}


@router.get("")
async def queue(
    request: Request,
    session: DatabaseSession,
    user: CurrentUser,
    demo: bool = False,
    offset: int = Query(0, ge=0),
) -> Record:
    items = list(
        await session.scalars(
            select(Ticket)
            .where(scope(user), Ticket.mode == "Demo" if demo else Ticket.mode != "Demo")
            .order_by(Ticket.created_at.desc(), Ticket.id.desc())
            .offset(offset)
            .limit(101)
        )
    )
    return dict(
        items=[compact(t) for t in items[:100]],
        more=len(items) > 100,
        member=member(user),
        live=request.app.state.settings.triage_live_enabled and member(user),
    )


@router.post("")
async def submit(
    payload: Intake, request: Request, session: DatabaseSession, user: CurrentUser
) -> Record:
    writable(user)
    if payload.kind == "Report":
        payload.priority = "—"
    elif payload.priority == "—":
        raise HTTPException(422, "Set a severity for incidents.")
    ticket, duplicate = await add(session, user, payload)
    await commit(session)
    return dict(**await detail(session, ticket, user, request), duplicate=duplicate)


@router.post("/demo")
async def demo(session: DatabaseSession, user: CurrentUser) -> Record:
    writable(user)
    count = 0
    for ref, sample in SAMPLES.items():
        payload = Intake(
            title=sample.title,
            kind=sample.kind,
            priority=sample.priority,
            reference=ref,
            original=sample.text,
        )
        _, duplicate = await add(session, user, payload, ref)
        count += int(not duplicate)
    await commit(session)
    return {"added": count}


@router.get("/{key}")
async def get(key: UUID, request: Request, session: DatabaseSession, user: CurrentUser) -> Record:
    return await detail(session, await get_ticket(session, user, key), user, request)


@router.get("/{key}/snapshot/{revision}")
async def snapshot(key: UUID, revision: int, session: DatabaseSession, user: CurrentUser) -> Record:
    await get_ticket(session, user, key)
    assessment = await session.scalar(
        select(ReviewEvent.snapshot).where(
            ReviewEvent.ticket_id == key, ReviewEvent.revision == revision
        )
    )
    if not assessment:
        raise HTTPException(404, "Snapshot not found")
    return dict(assessment)


@router.post("/{key}/decision")
async def decide(
    key: UUID, payload: Decision, request: Request, session: DatabaseSession, user: CurrentUser
) -> Record:
    writable(user)
    ticket = await get_ticket(session, user, key, payload.revision)
    action = payload.action
    if not payload.note.strip() or "\x00" in payload.note:
        raise HTTPException(422, "Record the reason for this decision.")
    closed = {"False positive", "Close benign", "Reviewed"}
    if user.role == UserRole.HUNTER and ticket.kind == "Incident" and action in closed | {"Reopen"}:
        raise HTTPException(403, "Incident disposition requires a SOC analyst.")
    if (ticket.decision in closed) != (action == "Reopen"):
        raise HTTPException(409, "Reopen a completed review before changing it.")
    if action in {"False positive", "Close benign"} and ticket.kind == "Report":
        raise HTTPException(422, "Use Reviewed for reports.")
    if action == "Reviewed" and ticket.kind != "Report":
        raise HTTPException(422, "Select an incident disposition.")
    ticket.decision = "Pending" if action == "Reopen" else action
    ticket.revision += 1
    event(session, ticket, user, action, payload.note.strip())
    await commit(session)
    await session.refresh(ticket)
    return await detail(session, ticket, user, request)


@router.post("/{key}/verification")
async def verify_context(
    key: UUID,
    payload: VerificationRequest,
    request: Request,
    session: DatabaseSession,
    user: CurrentUser,
) -> Record:
    if user.role not in {UserRole.ADMIN, UserRole.ANALYST}:
        raise HTTPException(403, "An analyst must verify local records.")
    ticket = await get_ticket(session, user, key, payload.revision)
    if ticket.mode == "Demo" or ticket.kind != "Incident" or ticket.priority not in {"P3", "P4"}:
        raise HTTPException(403, "Only workspace P3 and P4 incidents support local verification.")
    if ticket.decision not in {"Pending", "Investigate", "Escalate"}:
        raise HTTPException(409, "Reopen the review first.")
    try:
        ticket.assessment = review(ticket.assessment, payload, user.display_name)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    ticket.revision += 1
    action = "Context verified" if payload.verification else "Context removed"
    event(session, ticket, user, action, payload.note, True)
    await commit(session)
    await session.refresh(ticket)
    return await detail(session, ticket, user, request)


@router.post("/{key}/lookup")
async def lookup(
    key: UUID, payload: Lookup, request: Request, session: DatabaseSession, user: CurrentUser
) -> Record:
    writable(user)
    settings = request.app.state.settings
    if not member(user) or not settings.triage_live_enabled or not payload.confirmed:
        raise HTTPException(403, "Live lookups require explicit authorization.")
    t = await get_ticket(session, user, key, payload.revision)
    data = deepcopy(t.assessment)
    indices = list(dict.fromkeys([payload.index, *payload.additional]))
    if t.mode == "Demo" or any(
        not 0 <= i < len(data["rows"]) or not eligible(data["rows"][i], settings) for i in indices
    ):
        raise HTTPException(403, "Indicator excluded from external lookups.")
    if t.decision not in {"Pending", "Investigate", "Escalate"}:
        raise HTTPException(409, "Reopen the review first.")
    if t.revision >= 100:
        raise HTTPException(409, "Ticket investigation budget exhausted.")
    # Release the connection while awaiting providers. Recheck access and version afterwards.
    await session.commit()
    assessment = await request.app.state.passive.enrich(data, indices)
    await session.refresh(user)
    if not user.is_active or not member(user):
        raise HTTPException(403, "Access changed")
    writable(user)
    t = await get_ticket(session, user, key, payload.revision)
    t.assessment = assessment
    t.mode = "Hybrid"
    t.revision += 1
    event(session, t, user, "Lookup", "Indicators " + ", ".join(str(i + 1) for i in indices), True)
    await commit(session)
    await session.refresh(t)
    return await detail(session, t, user, request)


class DemoProfile(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    name: str = Field(min_length=1, max_length=60)
    version: str = Field(min_length=1, max_length=25)
    reference: str = Field(min_length=1, max_length=80)
    requires: list[str] = Field(min_length=1, max_length=20)
    change: str = Field(min_length=1, max_length=80)
    priority: Literal["P1", "P2", "P3", "P4"]
    recommendation: str = Field(min_length=1, max_length=250)


class Simulation(BaseModel):
    revision: int
    enabled: bool
    profile: DemoProfile | None = None


@router.post("/{key}/simulate")
async def simulate(
    key: UUID, payload: Simulation, request: Request, session: DatabaseSession, user: CurrentUser
) -> Record:
    writable(user)
    ticket = await get_ticket(session, user, key, payload.revision)
    if ticket.mode != "Demo":
        raise HTTPException(403, "Skills can only be simulated on built-in examples.")
    data = deepcopy(ticket.assessment)
    data["skill"] = None
    if payload.enabled:
        profile = payload.profile or DemoProfile.model_validate(DEMO_SKILL)
        matched = (
            profile.reference == ticket.reference
            and profile.priority == ticket.priority
            and profile.change in ticket.original
            and set(profile.requires) <= {r["value"] for r in data["rows"]}
        )
        data["skill"] = {**profile.model_dump(), "matched": matched}
    ticket.assessment = data
    ticket.revision += 1
    event(
        session,
        ticket,
        user,
        "Skill enabled" if payload.enabled else "Skill disabled",
        snapshot=True,
    )
    await commit(session)
    await session.refresh(ticket)
    return await detail(session, ticket, user, request)
