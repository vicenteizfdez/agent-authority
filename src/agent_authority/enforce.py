"""Punto de aplicación de la política (PEP).

Orden: verificar el token → evaluar la petición → auditar → devolver la decisión.
Falla en cerrado: cualquier error interno, o no poder escribir en el registro de
auditoría, produce `deny`. Una decisión que no consta no se concede.

Limitación: el PEP no lleva la cuenta del gasto ni de los usos (`daily_budget` y `max_uses`
solo se aplican si quien llama aporta `usage`) ni rechaza `request_id` repetidos.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from uuid import UUID

from agent_authority.audit.log import AuditLog
from agent_authority.grants.keys import KeyStore
from agent_authority.grants.tokens import TokenError, verify_token
from agent_authority.models import (
    ActionRequest,
    Decision,
    EvaluationContext,
    Outcome,
    Reason,
    ReasonCode,
    Usage,
)
from agent_authority.policy.engine import evaluate
from agent_authority.policy.model import Policy


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _deny(request: ActionRequest, code: ReasonCode, message: str, source: str) -> Decision:
    return Decision(
        outcome=Outcome.DENY,
        reasons=(Reason(code=code, message=message, source=source),),
        matched_policy="<none>",
        request_id=request.request_id,
    )


@dataclass(frozen=True)
class Enforcer:
    keystore: KeyStore
    policy: Policy
    audit: AuditLog
    issuer: str
    clock: Callable[[], datetime] = field(default=_utcnow)

    def authorize(
        self,
        token: str,
        request: ActionRequest,
        usage: Mapping[UUID, Usage] | None = None,
    ) -> Decision:
        """Decide y deja constancia. Nunca lanza: ante un fallo, deniega."""
        kid: str | None = None
        try:
            now = self.clock()
            decision, kid = self._decide(token, request, now, usage or {})
        except Exception as exc:
            now = _utcnow()
            decision = _deny(
                request,
                ReasonCode.INTERNAL_ERROR,
                f"error interno al decidir ({type(exc).__name__})",
                "enforcer",
            )

        try:
            self.audit.append(
                "decision",
                request.model_dump(mode="json"),
                ts=now,
                public={
                    "request_id": request.request_id,
                    "grant_id": request.grant_id,
                    "agent": request.agent,
                    "action": request.action,
                    "outcome": decision.outcome.value,
                    "codes": sorted(decision.codes),
                    "matched_policy": decision.matched_policy,
                    "kid": kid,
                },
            )
        except Exception as exc:
            return Decision(
                outcome=Outcome.DENY,
                reasons=(
                    *decision.reasons,
                    Reason(
                        code=ReasonCode.AUDIT_UNAVAILABLE,
                        message=f"no se pudo auditar la decisión ({type(exc).__name__})",
                        source="enforcer",
                    ),
                ),
                matched_policy=decision.matched_policy,
                request_id=request.request_id,
            )
        return decision

    def _decide(
        self,
        token: str,
        request: ActionRequest,
        now: datetime,
        usage: Mapping[UUID, Usage],
    ) -> tuple[Decision, str | None]:
        try:
            verified = verify_token(token, self.keystore, issuer=self.issuer, now=now)
        except TokenError as exc:
            return _deny(request, exc.code, exc.message, "token"), None
        ctx = EvaluationContext(now=now, usage=usage)
        return evaluate(request, verified.chain, self.policy, ctx), verified.kid
