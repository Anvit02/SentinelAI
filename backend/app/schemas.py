"""Validated API request schemas."""

from datetime import datetime
from typing import Literal
from pydantic import BaseModel, Field, ConfigDict

class EventInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user: str = Field(
        min_length=1,
        max_length=255
    )

    type: Literal[
        "impossible_travel",
        "brute_force",
        "normal_login",
        "token_creation",
        "failed_login",
        "privilege_escalation",
    ]

    ip: str = Field(min_length=3, max_length=45)

    country: str = Field(min_length=2, max_length=2)

    failed_logins: int = Field(
        default=0,
        ge=0,
        le=100000
    )

    privileged_token: bool = False

    description: str = Field(
        default="",
        max_length=1000
    )

    occurred_at: datetime | None = None


class StatusInput(BaseModel):
    status: Literal[
        "awaiting_human_review",
        "in_progress",
        "resolved",
        "dismissed",
    ]
