"""Motor de decisión: función pura y determinista.

`evaluate` no lee relojes, ficheros ni bases de datos: todo llega por parámetro.
Recoge todos los motivos (no se detiene en el primero) para que la decisión sea explicable.
La petición debe caber en cada grant de la cadena y además en la política.
"""

from __future__ import annotations

from collections.abc import Sequence

from agent_authority.models import (
    APPROVAL_CODES,
    ActionRequest,
    Decision,
    EvaluationContext,
    Grant,
    Outcome,
    Reason,
    ReasonCode,
    Usage,
    action_covers,
    linkage_violations,
    narrowing_violations,
)
from agent_authority.policy.model import Policy

_NO_USAGE = Usage()


def _request_reasons(request: ActionRequest) -> list[Reason]:
    out: list[Reason] = []
    if request.amount is not None:
        if request.currency is None:
            out.append(
                Reason(
                    code=ReasonCode.CURRENCY_MISSING,
                    message="la petición lleva importe pero no moneda",
                    source="request",
                )
            )
        if request.counterparty is None:
            out.append(
                Reason(
                    code=ReasonCode.COUNTERPARTY_MISSING,
                    message="la petición lleva importe pero no contraparte",
                    source="request",
                )
            )
    return out


def _chain_reasons(
    request: ActionRequest, chain: Sequence[Grant], ctx: EvaluationContext
) -> list[Reason]:
    def reason(code: ReasonCode, message: str) -> Reason:
        return Reason(code=code, message=message, source="chain")

    if not chain:
        return [reason(ReasonCode.NO_GRANT, "no hay grant válido para esta petición")]

    out: list[Reason] = []
    if len(chain) > ctx.max_chain_depth:
        out.append(
            reason(
                ReasonCode.CHAIN_TOO_DEEP,
                f"cadena de {len(chain)} grants > máximo {ctx.max_chain_depth}",
            )
        )
    if chain[0].delegated_from is not None:
        out.append(reason(ReasonCode.CHAIN_BROKEN, "el primer grant de la cadena no es raíz"))
    if len({g.id for g in chain}) != len(chain):
        out.append(reason(ReasonCode.CHAIN_BROKEN, "hay grants repetidos en la cadena"))

    for parent, child in zip(chain, chain[1:], strict=False):
        for problem in linkage_violations(parent, child):
            out.append(reason(ReasonCode.CHAIN_BROKEN, f"grant {child.id}: {problem}"))
        for problem in narrowing_violations(parent.constraints, child.constraints):
            out.append(reason(ReasonCode.DELEGATION_WIDENS, f"grant {child.id}: {problem}"))

    leaf = chain[-1]
    if request.grant_id != leaf.id:
        out.append(reason(ReasonCode.GRANT_MISMATCH, "la petición cita un grant distinto"))
    if request.agent != leaf.subject:
        out.append(
            reason(ReasonCode.SUBJECT_MISMATCH, "el agente no es el sujeto del grant presentado")
        )
    return out


def _grant_reasons(request: ActionRequest, grant: Grant, ctx: EvaluationContext) -> list[Reason]:
    c = grant.constraints
    usage = ctx.usage.get(grant.id, _NO_USAGE)
    out: list[Reason] = []

    def add(code: ReasonCode, message: str) -> None:
        out.append(Reason(code=code, message=message, source=f"grant:{grant.id}"))

    if ctx.now < c.not_before:
        add(ReasonCode.GRANT_NOT_YET_VALID, "el grant todavía no está vigente")
    if ctx.now >= c.not_after:
        add(ReasonCode.GRANT_EXPIRED, "el grant ha caducado")

    if not any(action_covers(p, request.action) for p in c.allowed_actions):
        add(ReasonCode.ACTION_NOT_ALLOWED, f"acción {request.action!r} fuera de allowed_actions")

    if request.counterparty is not None and request.counterparty not in c.allowed_counterparties:
        add(
            ReasonCode.COUNTERPARTY_NOT_ALLOWED,
            "la contraparte no está en allowed_counterparties",
        )

    if c.max_uses is not None and usage.uses >= c.max_uses:
        add(ReasonCode.MAX_USES_EXCEEDED, f"usos {usage.uses} >= max_uses {c.max_uses}")

    amount = request.amount
    if amount is None:
        return out

    if c.max_amount_per_tx is None:
        add(ReasonCode.NO_MONETARY_AUTHORITY, "el grant no concede autoridad sobre dinero")
    elif amount > c.max_amount_per_tx:
        add(
            ReasonCode.AMOUNT_OVER_TX_LIMIT,
            f"tx {amount} > max_amount_per_tx {c.max_amount_per_tx}",
        )

    if request.currency is not None and c.currency is not None and request.currency != c.currency:
        add(
            ReasonCode.CURRENCY_MISMATCH,
            f"moneda {request.currency} distinta de la del grant ({c.currency})",
        )

    if c.daily_budget is not None and usage.spent_today + amount > c.daily_budget:
        add(
            ReasonCode.BUDGET_EXCEEDED,
            f"gastado {usage.spent_today} + tx {amount} > daily_budget {c.daily_budget}",
        )

    if c.require_approval_over is not None and amount > c.require_approval_over:
        add(
            ReasonCode.APPROVAL_REQUIRED,
            f"tx {amount} > require_approval_over {c.require_approval_over}",
        )
    return out


def _policy_reasons(request: ActionRequest, policy: Policy) -> tuple[list[Reason], str]:
    matching = [r for r in policy.rules if any(action_covers(p, request.action) for p in r.actions)]
    denies = [r for r in matching if r.effect == "deny"]
    allows = [r for r in matching if r.effect == "allow"]

    if denies:
        rule = denies[0]
        matched = f"{policy.id}/{rule.id}"
        return (
            [
                Reason(
                    code=ReasonCode.POLICY_DENY_RULE,
                    message=f"la regla {rule.id!r} prohíbe la acción {request.action!r}",
                    source=f"policy:{matched}",
                )
            ],
            matched,
        )

    if not allows:
        matched = f"{policy.id}/<default-deny>"
        return (
            [
                Reason(
                    code=ReasonCode.POLICY_NO_MATCH,
                    message=f"ninguna regla permite la acción {request.action!r}",
                    source=f"policy:{matched}",
                )
            ],
            matched,
        )

    rule = allows[0]
    matched = f"{policy.id}/{rule.id}"
    out: list[Reason] = []

    def add(code: ReasonCode, message: str) -> None:
        out.append(Reason(code=code, message=message, source=f"policy:{matched}"))

    if rule.counterparties is not None and (
        request.counterparty is None or request.counterparty not in rule.counterparties
    ):
        add(
            ReasonCode.POLICY_COUNTERPARTY_NOT_ALLOWED,
            "la contraparte no está permitida por la política",
        )

    amount = request.amount
    if amount is not None:
        if rule.currency is not None and request.currency != rule.currency:
            add(
                ReasonCode.POLICY_CURRENCY_MISMATCH,
                f"la política solo admite {rule.currency}",
            )
        if rule.max_amount_per_tx is not None and amount > rule.max_amount_per_tx:
            add(
                ReasonCode.POLICY_AMOUNT_OVER_LIMIT,
                f"tx {amount} > límite de la política {rule.max_amount_per_tx}",
            )
        if rule.require_approval_over is not None and amount > rule.require_approval_over:
            add(
                ReasonCode.POLICY_APPROVAL_REQUIRED,
                f"tx {amount} > umbral de aprobación de la política {rule.require_approval_over}",
            )

    if rule.require_amount and amount is None:
        add(
            ReasonCode.POLICY_AMOUNT_REQUIRED,
            f"la acción {request.action!r} exige declarar el importe",
        )

    if rule.always_require_approval:
        add(ReasonCode.POLICY_APPROVAL_REQUIRED, "la política exige aprobación humana siempre")

    return out, matched


def evaluate(
    request: ActionRequest,
    chain: Sequence[Grant],
    policy: Policy,
    ctx: EvaluationContext,
) -> Decision:
    """Decide si `request` cabe en la cadena de grants (raíz → hoja) y en la política.

    `deny` gana a `needs_approval`, que gana a `allow`.
    """
    if ctx.now.tzinfo is None:
        raise ValueError("ctx.now debe llevar zona horaria")

    reasons = _request_reasons(request)
    reasons += _chain_reasons(request, chain, ctx)
    for grant in chain:
        reasons += _grant_reasons(request, grant, ctx)
    policy_reasons, matched = _policy_reasons(request, policy)
    reasons += policy_reasons

    blocking = [r for r in reasons if r.code not in APPROVAL_CODES]
    if blocking:
        outcome = Outcome.DENY
    elif reasons:
        outcome = Outcome.NEEDS_APPROVAL
    else:
        outcome = Outcome.ALLOW
        reasons = [
            Reason(
                code=ReasonCode.ALLOWED,
                message="la petición cabe en el grant y en la política",
                source=f"policy:{matched}",
            )
        ]

    return Decision(
        outcome=outcome,
        reasons=tuple(reasons),
        matched_policy=matched,
        request_id=request.request_id,
    )
