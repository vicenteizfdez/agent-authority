"""Modelo de dominio.

Regla central: un grant hijo solo puede restringir al padre. Se comprueba aquí
(`delegation_violations`) y el motor lo vuelve a comprobar en cada evaluación.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal
from enum import StrEnum
from typing import Annotated, Any, Literal, Self
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator, model_validator

# "payments.create" o, con comodín final, "payments.*". No existe el comodín global "*".
_ACTION_PATTERN_RE = re.compile(r"^[a-z0-9_]+(\.[a-z0-9_]+)*(\.\*)?$")
_ACTION_RE = re.compile(r"^[a-z0-9_]+(\.[a-z0-9_]+)*$")
_CURRENCY_RE = re.compile(r"^[A-Z]{3}$")

MAX_CHAIN_DEPTH = 4  # grants en una cadena de delegación, raíz incluida

PositiveDecimal = Annotated[Decimal, Field(gt=0, allow_inf_nan=False, max_digits=20)]
NonNegativeDecimal = Annotated[Decimal, Field(ge=0, allow_inf_nan=False, max_digits=20)]


def action_covers(pattern: str, action: str) -> bool:
    """¿El patrón cubre la acción (o el patrón más estrecho) dada?"""
    if pattern == action:
        return True
    return pattern.endswith(".*") and action.startswith(pattern[:-1])


def normalize_counterparty(value: str) -> str:
    """Forma única para comparar contrapartes: sin espacios y en mayúsculas."""
    return "".join(value.split()).upper()


def validate_action_pattern(value: str) -> str:
    if not _ACTION_PATTERN_RE.fullmatch(value):
        raise ValueError(f"patrón de acción no válido: {value!r}")
    return value


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class Outcome(StrEnum):
    ALLOW = "allow"
    NEEDS_APPROVAL = "needs_approval"
    DENY = "deny"


_SEVERITY = {Outcome.ALLOW: 0, Outcome.NEEDS_APPROVAL: 1, Outcome.DENY: 2}


def severity(outcome: Outcome) -> int:
    """Orden de restricción: allow < needs_approval < deny."""
    return _SEVERITY[outcome]


class ReasonCode(StrEnum):
    """Códigos estables. El texto del motivo puede cambiar; el código no."""

    ALLOWED = "ALLOWED"
    # Cadena de grants
    NO_GRANT = "NO_GRANT"
    GRANT_MISMATCH = "GRANT_MISMATCH"
    SUBJECT_MISMATCH = "SUBJECT_MISMATCH"
    CHAIN_BROKEN = "CHAIN_BROKEN"
    CHAIN_TOO_DEEP = "CHAIN_TOO_DEEP"
    DELEGATION_WIDENS = "DELEGATION_WIDENS"
    # Restricciones del grant
    GRANT_NOT_YET_VALID = "GRANT_NOT_YET_VALID"
    GRANT_EXPIRED = "GRANT_EXPIRED"
    ACTION_NOT_ALLOWED = "ACTION_NOT_ALLOWED"
    COUNTERPARTY_NOT_ALLOWED = "COUNTERPARTY_NOT_ALLOWED"
    COUNTERPARTY_MISSING = "COUNTERPARTY_MISSING"
    CURRENCY_MISSING = "CURRENCY_MISSING"
    CURRENCY_MISMATCH = "CURRENCY_MISMATCH"
    NO_MONETARY_AUTHORITY = "NO_MONETARY_AUTHORITY"
    AMOUNT_OVER_TX_LIMIT = "AMOUNT_OVER_TX_LIMIT"
    BUDGET_EXCEEDED = "BUDGET_EXCEEDED"
    MAX_USES_EXCEEDED = "MAX_USES_EXCEEDED"
    APPROVAL_REQUIRED = "APPROVAL_REQUIRED"
    # Política de la organización
    POLICY_NO_MATCH = "POLICY_NO_MATCH"
    POLICY_DENY_RULE = "POLICY_DENY_RULE"
    POLICY_COUNTERPARTY_NOT_ALLOWED = "POLICY_COUNTERPARTY_NOT_ALLOWED"
    POLICY_CURRENCY_MISMATCH = "POLICY_CURRENCY_MISMATCH"
    POLICY_AMOUNT_OVER_LIMIT = "POLICY_AMOUNT_OVER_LIMIT"
    POLICY_AMOUNT_REQUIRED = "POLICY_AMOUNT_REQUIRED"
    POLICY_APPROVAL_REQUIRED = "POLICY_APPROVAL_REQUIRED"
    # Token y punto de aplicación
    TOKEN_INVALID = "TOKEN_INVALID"
    TOKEN_UNKNOWN_KEY = "TOKEN_UNKNOWN_KEY"
    TOKEN_EXPIRED = "TOKEN_EXPIRED"
    TOKEN_NOT_YET_VALID = "TOKEN_NOT_YET_VALID"
    TOKEN_CLAIMS_INCONSISTENT = "TOKEN_CLAIMS_INCONSISTENT"
    INTERNAL_ERROR = "INTERNAL_ERROR"
    AUDIT_UNAVAILABLE = "AUDIT_UNAVAILABLE"


APPROVAL_CODES = frozenset({ReasonCode.APPROVAL_REQUIRED, ReasonCode.POLICY_APPROVAL_REQUIRED})


class Principal(_Frozen):
    """Quien delega: una persona o una organización."""

    id: str = Field(min_length=1)
    kind: Literal["human", "org"] = "human"


class Agent(_Frozen):
    """Agente que recibe autoridad. `owner` es el principal responsable."""

    id: str = Field(min_length=1)
    owner: str = Field(min_length=1)


class Constraint(_Frozen):
    """Lo que un grant permite. Lo que no aparece aquí está denegado.

    Semántica de `None`:
    - `max_amount_per_tx`: sin autoridad sobre dinero.
    - `daily_budget`, `max_uses`: sin tope acumulado propio.
    - `require_approval_over`: este grant no exige aprobación.
    En un grant delegado, los tres últimos heredan además el límite de sus ancestros.
    """

    allowed_actions: tuple[str, ...]
    allowed_counterparties: tuple[str, ...] = ()
    max_amount_per_tx: PositiveDecimal | None = None
    daily_budget: NonNegativeDecimal | None = None
    currency: str | None = None
    require_approval_over: NonNegativeDecimal | None = None
    not_before: AwareDatetime
    not_after: AwareDatetime
    max_uses: Annotated[int, Field(ge=1)] | None = None

    @field_validator("allowed_actions")
    @classmethod
    def _check_actions(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(validate_action_pattern(v) for v in value)

    @field_validator("allowed_counterparties")
    @classmethod
    def _normalize_counterparties(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        normalized = tuple(normalize_counterparty(v) for v in value)
        if any(not v for v in normalized):
            raise ValueError("contraparte vacía")
        return normalized

    @field_validator("currency")
    @classmethod
    def _check_currency(cls, value: str | None) -> str | None:
        if value is not None and not _CURRENCY_RE.fullmatch(value):
            raise ValueError("la moneda debe ser un código de tres letras mayúsculas")
        return value

    @model_validator(mode="after")
    def _check_consistency(self) -> Self:
        if self.not_before >= self.not_after:
            raise ValueError("not_before debe ser anterior a not_after")
        monetary = (self.max_amount_per_tx, self.daily_budget, self.require_approval_over)
        if any(v is not None for v in monetary) and self.currency is None:
            raise ValueError("los límites monetarios exigen declarar la moneda")
        return self


class Grant(_Frozen):
    id: UUID
    issuer: str = Field(min_length=1, max_length=256)
    subject: str = Field(min_length=1, max_length=256)
    delegated_from: UUID | None = None
    constraints: Constraint


class ActionRequest(_Frozen):
    agent: str = Field(min_length=1, max_length=256)
    grant_id: UUID
    action: str = Field(max_length=128)
    args: dict[str, Any] = Field(default_factory=dict)
    amount: PositiveDecimal | None = None
    currency: str | None = None
    counterparty: str | None = Field(default=None, max_length=128)
    context_hash: str = Field(default="", max_length=128)
    request_id: UUID
    ts: AwareDatetime

    @field_validator("action")
    @classmethod
    def _check_action(cls, value: str) -> str:
        if not _ACTION_RE.fullmatch(value):
            raise ValueError(f"acción no válida: {value!r}")
        return value

    @field_validator("counterparty")
    @classmethod
    def _normalize_counterparty(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = normalize_counterparty(value)
        if not normalized:
            raise ValueError("contraparte vacía")
        return normalized


class Reason(_Frozen):
    code: ReasonCode
    message: str
    source: str  # "request", "chain", "grant:<id>" o "policy:<id>/<regla>"


class Decision(_Frozen):
    outcome: Outcome
    reasons: tuple[Reason, ...]
    matched_policy: str
    request_id: UUID

    @property
    def codes(self) -> frozenset[ReasonCode]:
        return frozenset(r.code for r in self.reasons)


class Usage(_Frozen):
    """Consumo ya contabilizado de un grant. Lo aporta quien llama."""

    spent_today: NonNegativeDecimal = Decimal(0)
    uses: Annotated[int, Field(ge=0)] = 0


@dataclass(frozen=True)
class EvaluationContext:
    """Todo lo que el motor necesita además de la petición. El motor no lee relojes ni estado."""

    now: datetime
    usage: Mapping[UUID, Usage] = field(default_factory=dict)
    max_chain_depth: int = MAX_CHAIN_DEPTH


def narrowing_violations(parent: Constraint, child: Constraint) -> list[str]:
    """Lista de formas en que `child` amplía a `parent`. Vacía si solo restringe."""
    out: list[str] = []

    for pattern in child.allowed_actions:
        if not any(action_covers(p, pattern) for p in parent.allowed_actions):
            out.append(f"la acción {pattern!r} no está cubierta por el padre")

    extra = set(child.allowed_counterparties) - set(parent.allowed_counterparties)
    if extra:
        out.append(f"{len(extra)} contraparte(s) no permitidas por el padre")

    if child.currency is not None and child.currency != parent.currency:
        out.append("la moneda no coincide con la del padre")

    if child.max_amount_per_tx is not None and (
        parent.max_amount_per_tx is None or child.max_amount_per_tx > parent.max_amount_per_tx
    ):
        out.append("max_amount_per_tx supera al del padre")

    # En estos tres, None en el hijo significa «sin límite propio»: hereda el del padre,
    # que el motor aplica siempre porque evalúa la petición contra toda la cadena.
    if (
        parent.daily_budget is not None
        and child.daily_budget is not None
        and child.daily_budget > parent.daily_budget
    ):
        out.append("daily_budget supera al del padre")

    if (
        parent.require_approval_over is not None
        and child.require_approval_over is not None
        and child.require_approval_over > parent.require_approval_over
    ):
        out.append("require_approval_over es más laxo que el del padre")

    if (
        parent.max_uses is not None
        and child.max_uses is not None
        and child.max_uses > parent.max_uses
    ):
        out.append("max_uses supera al del padre")

    if child.not_before < parent.not_before:
        out.append("not_before es anterior al del padre")
    if child.not_after > parent.not_after:
        out.append("not_after es posterior al del padre")

    return out


def linkage_violations(parent: Grant, child: Grant) -> list[str]:
    """Errores de enlace: el hijo debe colgar del padre y emitirlo quien posee el padre."""
    out: list[str] = []
    if child.delegated_from != parent.id:
        out.append("delegated_from no apunta al padre")
    if child.issuer != parent.subject:
        out.append("el emisor del hijo no es el sujeto del padre")
    if child.id == parent.id:
        out.append("el hijo tiene el mismo id que el padre")
    return out


def delegation_violations(parent: Grant, child: Grant) -> list[str]:
    """Enlace y estrechamiento juntos. Vacía si la delegación es válida."""
    return linkage_violations(parent, child) + narrowing_violations(
        parent.constraints, child.constraints
    )
