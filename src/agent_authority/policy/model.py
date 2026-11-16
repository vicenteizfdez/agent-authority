"""Política de la organización: el techo que ningún grant puede superar.

Semántica (fija, no configurable):
- Sin regla que cubra la acción, se deniega.
- Una regla `deny` que cubra la acción gana a cualquier `allow`.
- Entre las reglas `allow` que cubren la acción se aplica la primera del fichero.
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Literal, Self

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from agent_authority.models import (
    NonNegativeDecimal,
    PositiveDecimal,
    normalize_counterparty,
    validate_action_pattern,
)

_ID = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9_-]*$")]


class Rule(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    id: _ID
    effect: Literal["allow", "deny"]
    actions: Annotated[tuple[str, ...], Field(min_length=1)]
    # Los campos siguientes solo valen en reglas allow. None = la política no limita ese aspecto.
    counterparties: tuple[str, ...] | None = None
    max_amount_per_tx: PositiveDecimal | None = None
    currency: str | None = None
    require_approval_over: NonNegativeDecimal | None = None
    always_require_approval: bool = False
    # La acción mueve dinero: una petición sin importe declarado se deniega.
    require_amount: bool = False

    @field_validator("actions")
    @classmethod
    def _check_actions(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(validate_action_pattern(v) for v in value)

    @field_validator("counterparties")
    @classmethod
    def _normalize(cls, value: tuple[str, ...] | None) -> tuple[str, ...] | None:
        if value is None:
            return None
        return tuple(normalize_counterparty(v) for v in value)

    @model_validator(mode="after")
    def _deny_rules_carry_no_limits(self) -> Self:
        if self.effect == "deny" and (
            self.counterparties is not None
            or self.max_amount_per_tx is not None
            or self.currency is not None
            or self.require_approval_over is not None
            or self.always_require_approval
            or self.require_amount
        ):
            raise ValueError(f"la regla deny {self.id!r} no admite límites")
        return self


class Policy(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    version: Literal[1]
    id: _ID
    rules: tuple[Rule, ...] = ()

    @model_validator(mode="after")
    def _unique_rule_ids(self) -> Self:
        ids = [r.id for r in self.rules]
        if len(ids) != len(set(ids)):
            raise ValueError("hay identificadores de regla repetidos")
        return self


def parse_policy(text: str) -> Policy:
    return Policy.model_validate(yaml.safe_load(text))


def load_policy(path: str | Path) -> Policy:
    return parse_policy(Path(path).read_text(encoding="utf-8"))
