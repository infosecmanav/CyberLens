"""Triage records and their append-only review history."""

from typing import Any
from uuid import UUID

from sqlalchemy import JSON, Boolean, ForeignKey, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class Ticket(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "triage_tickets"
    __table_args__ = (UniqueConstraint("owner_id", "fingerprint"),)

    owner_id: Mapped[UUID] = mapped_column(ForeignKey("users.id"))
    shared: Mapped[bool] = mapped_column(Boolean, default=False)
    fingerprint: Mapped[str] = mapped_column(String(64))
    kind: Mapped[str] = mapped_column(String(16))
    mode: Mapped[str] = mapped_column(String(16))
    title: Mapped[str] = mapped_column(String(160))
    priority: Mapped[str] = mapped_column(String(4))
    reference: Mapped[str] = mapped_column(String(80))
    original: Mapped[str] = mapped_column(Text)
    assessment: Mapped[dict[str, Any]] = mapped_column(JSON)
    decision: Mapped[str] = mapped_column(String(32), default="Pending")
    revision: Mapped[int] = mapped_column(default=1)


class ReviewEvent(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "triage_events"
    __table_args__ = (UniqueConstraint("ticket_id", "revision"),)

    ticket_id: Mapped[UUID] = mapped_column(ForeignKey("triage_tickets.id"))
    actor_id: Mapped[UUID] = mapped_column(ForeignKey("users.id"))
    action: Mapped[str] = mapped_column(String(48))
    note: Mapped[str] = mapped_column(Text)
    revision: Mapped[int]
    snapshot: Mapped[dict[str, Any] | None] = mapped_column(JSON)
