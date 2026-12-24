"""Evidence for one ticket, entered independently of the untrusted incident body."""

from copy import deepcopy
from datetime import UTC, datetime, timedelta
from typing import Any, Self

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

from app.triage.scoring import assess, evidence

Reference = r"^[a-zA-Z0-9][a-zA-Z0-9_.:/-]{1,79}$"


class ApprovedActivity(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    reference: str = Field(pattern=Reference)
    observed: AwareDatetime
    start: AwareDatetime
    end: AwareDatetime

    @model_validator(mode="after")
    def window(self) -> Self:
        if not self.start <= self.observed < self.end or self.observed > datetime.now(UTC):
            raise ValueError("Event must have occurred within the approved window")
        if self.end - self.start > timedelta(days=31):
            raise ValueError("Use a bounded approval window")
        return self


class Verification(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    inventory: str = Field(pattern=Reference)
    indices: list[int] = Field(min_length=1, max_length=250)
    activity: ApprovedActivity | None = None
    confirmed: bool

    @model_validator(mode="after")
    def check(self) -> Self:
        if not self.confirmed or len(set(self.indices)) != len(self.indices):
            raise ValueError("Confirm the selected inventory matches")
        if self.activity and self.activity.reference.casefold() == self.inventory.casefold():
            raise ValueError("Provide a separate activity record")
        return self


class VerificationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    revision: int = Field(ge=1)
    note: str = Field(min_length=5, max_length=480, pattern=r"^[^\x00]+$")
    verification: Verification | None


def review(
    previous: dict[str, Any],
    payload: VerificationRequest,
    actor: str,
) -> dict[str, Any]:
    data = deepcopy(previous)
    info = payload.verification
    if info and any(i < 0 or i >= len(data["rows"]) for i in info.indices):
        raise ValueError("Invalid indicator selection")
    if not info and not data.get("verification"):
        raise ValueError("No verified context to remove")
    data.pop("verification", None)
    if info:
        data["verification"] = {
            **info.model_dump(mode="json", exclude={"confirmed"}),
            "checked": datetime.now(UTC).isoformat(),
            "reviewer": actor,
            "note": payload.note,
        }
    for i, row in enumerate(data["rows"]):
        row["evidence"] = [e for e in row["evidence"] if e["source"] != "Verified inventory"]
        if info and i in info.indices:
            row["evidence"].append(
                evidence(
                    "Verified inventory",
                    "SUCCESS",
                    1,
                    f"Analyst verified this indicator against {info.inventory}",
                    "local inventory",
                )
            )
    return assess(data)
