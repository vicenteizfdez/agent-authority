"""Pruebas de políticas en formato given/when/then (YAML).

Un fichero de casos define grants con nombre y una lista de casos. Cada caso dice qué
cadena presenta el agente (`given`), qué pide (`when`) y qué debe decidirse (`then`).
`then.codes` es el conjunto exacto de códigos de motivo esperados.
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any
from uuid import NAMESPACE_URL, UUID, uuid5

import yaml
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from agent_authority.models import (
    ActionRequest,
    Constraint,
    Decision,
    EvaluationContext,
    Grant,
    Outcome,
    ReasonCode,
    Usage,
)
from agent_authority.policy.engine import evaluate
from agent_authority.policy.model import Policy, load_policy


def grant_id_for(name: str) -> UUID:
    """UUID estable derivado del nombre, para que los ficheros de casos sean legibles."""
    return uuid5(NAMESPACE_URL, f"agent-authority:grant:{name}")


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class GrantSpec(_Model):
    issuer: str
    subject: str
    delegated_from: str | None = None
    constraints: Constraint


class Given(_Model):
    chain: tuple[str, ...] = ()
    now: AwareDatetime | None = None
    usage: dict[str, Usage] = Field(default_factory=dict)


class When(_Model):
    agent: str
    grant: str | None = None
    action: str
    amount: Decimal | None = None
    currency: str | None = None
    counterparty: str | None = None
    args: dict[str, Any] = Field(default_factory=dict)


class Then(_Model):
    outcome: Outcome
    codes: frozenset[ReasonCode]


class Case(_Model):
    name: str
    given: Given = Given()
    when: When
    then: Then


class CaseFile(_Model):
    policy: str
    now: AwareDatetime
    grants: dict[str, GrantSpec] = Field(default_factory=dict)
    cases: tuple[Case, ...]


@dataclass(frozen=True)
class CaseResult:
    name: str
    passed: bool
    expected: Then
    decision: Decision

    def describe(self) -> str:
        if self.passed:
            return f"OK   {self.name}"
        got = ", ".join(sorted(self.decision.codes))
        want = ", ".join(sorted(self.expected.codes))
        return (
            f"FAIL {self.name}: esperado {self.expected.outcome.value} [{want}], "
            f"obtenido {self.decision.outcome.value} [{got}]"
        )


def load_case_file(path: str | Path) -> tuple[CaseFile, Policy]:
    path = Path(path)
    spec = CaseFile.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
    return spec, load_policy(path.parent / spec.policy)


def _build_grants(spec: CaseFile) -> dict[str, Grant]:
    return {
        name: Grant(
            id=grant_id_for(name),
            issuer=g.issuer,
            subject=g.subject,
            delegated_from=grant_id_for(g.delegated_from) if g.delegated_from else None,
            constraints=g.constraints,
        )
        for name, g in spec.grants.items()
    }


def run_case(spec: CaseFile, policy: Policy, case: Case) -> CaseResult:
    grants = _build_grants(spec)
    now = case.given.now or spec.now
    chain = [grants[name] for name in case.given.chain]
    # Sin grant citado, la petición apunta a un id que no existe.
    cited = case.when.grant if case.when.grant is not None else "<ninguno>"
    request = ActionRequest(
        agent=case.when.agent,
        grant_id=grant_id_for(cited),
        action=case.when.action,
        args=case.when.args,
        amount=case.when.amount,
        currency=case.when.currency,
        counterparty=case.when.counterparty,
        request_id=uuid5(NAMESPACE_URL, f"agent-authority:case:{case.name}"),
        ts=now,
    )
    ctx = EvaluationContext(
        now=now,
        usage={grant_id_for(name): usage for name, usage in case.given.usage.items()},
    )
    decision = evaluate(request, chain, policy, ctx)
    passed = decision.outcome == case.then.outcome and decision.codes == case.then.codes
    return CaseResult(name=case.name, passed=passed, expected=case.then, decision=decision)


def run_case_file(path: str | Path) -> list[CaseResult]:
    spec, policy = load_case_file(path)
    return [run_case(spec, policy, case) for case in spec.cases]
