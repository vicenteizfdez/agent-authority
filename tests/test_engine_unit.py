from __future__ import annotations

from datetime import UTC, datetime, timedelta
from decimal import Decimal
from uuid import uuid4

import pytest
from pydantic import ValidationError

from agent_authority.models import (
    ActionRequest,
    Constraint,
    EvaluationContext,
    Grant,
    Outcome,
    ReasonCode,
    Usage,
    action_covers,
)
from agent_authority.policy.engine import evaluate
from agent_authority.policy.model import Policy, Rule, parse_policy

NOW = datetime(2026, 11, 16, 9, 0, tzinfo=UTC)


def make_grant(**overrides: object) -> Grant:
    fields: dict[str, object] = {
        "allowed_actions": ("payments.create",),
        "allowed_counterparties": ("ES01",),
        "currency": "EUR",
        "max_amount_per_tx": Decimal("500"),
        "not_before": NOW - timedelta(hours=1),
        "not_after": NOW + timedelta(hours=1),
    }
    fields.update(overrides)
    return Grant(
        id=uuid4(),
        issuer="user:laura",
        subject="agent:ap",
        constraints=Constraint.model_validate(fields),
    )


def make_request(grant: Grant, **overrides: object) -> ActionRequest:
    fields: dict[str, object] = {
        "agent": grant.subject,
        "grant_id": grant.id,
        "action": "payments.create",
        "amount": Decimal("100"),
        "currency": "EUR",
        "counterparty": "ES01",
        "request_id": uuid4(),
        "ts": NOW,
    }
    fields.update(overrides)
    return ActionRequest.model_validate(fields)


ALLOW_PAYMENTS = Policy(
    version=1, id="p", rules=(Rule(id="pagos", effect="allow", actions=("payments.*",)),)
)


def test_action_covers() -> None:
    assert action_covers("payments.create", "payments.create")
    assert action_covers("payments.*", "payments.create")
    assert action_covers("payments.*", "payments.sepa.*")
    assert not action_covers("payments.*", "payments")
    assert not action_covers("payments.*", "paymentsx.create")
    assert not action_covers("payments.create", "payments.*")


@pytest.mark.parametrize("pattern", ["*", "", "Payments.create", "payments..create", "a.*.b"])
def test_patrones_de_accion_invalidos(pattern: str) -> None:
    with pytest.raises(ValidationError):
        make_grant(allowed_actions=(pattern,))


def test_no_hay_limites_monetarios_sin_moneda() -> None:
    with pytest.raises(ValidationError):
        make_grant(currency=None)


@pytest.mark.parametrize("amount", ["0", "-1", "NaN", "Infinity"])
def test_importes_invalidos_en_la_peticion(amount: str) -> None:
    with pytest.raises(ValidationError):
        make_request(make_grant(), amount=Decimal(amount))


def test_el_limite_por_transaccion_es_inclusivo() -> None:
    grant = make_grant()
    ctx = EvaluationContext(now=NOW)
    at_limit = evaluate(make_request(grant, amount=Decimal("500")), [grant], ALLOW_PAYMENTS, ctx)
    over = evaluate(make_request(grant, amount=Decimal("500.01")), [grant], ALLOW_PAYMENTS, ctx)
    assert at_limit.outcome is Outcome.ALLOW
    assert over.codes == {ReasonCode.AMOUNT_OVER_TX_LIMIT}


def test_max_uses() -> None:
    grant = make_grant(max_uses=2)
    request = make_request(grant)
    one = EvaluationContext(now=NOW, usage={grant.id: Usage(uses=1)})
    two = EvaluationContext(now=NOW, usage={grant.id: Usage(uses=2)})
    assert evaluate(request, [grant], ALLOW_PAYMENTS, one).outcome is Outcome.ALLOW
    assert evaluate(request, [grant], ALLOW_PAYMENTS, two).codes == {ReasonCode.MAX_USES_EXCEEDED}


def test_el_gasto_del_padre_tambien_cuenta_para_el_hijo() -> None:
    parent = make_grant(daily_budget=Decimal("1000"))
    child = Grant(
        id=uuid4(),
        issuer=parent.subject,
        subject="agent:sub",
        delegated_from=parent.id,
        constraints=parent.constraints,
    )
    request = make_request(child)
    ctx = EvaluationContext(now=NOW, usage={parent.id: Usage(spent_today=Decimal("950"))})
    decision = evaluate(request, [parent, child], ALLOW_PAYMENTS, ctx)
    assert decision.outcome is Outcome.DENY
    assert decision.codes == {ReasonCode.BUDGET_EXCEEDED}
    assert [r.source for r in decision.reasons] == [f"grant:{parent.id}"]


def test_cadena_demasiado_larga() -> None:
    chain = [make_grant()]
    for i in range(4):
        prev = chain[-1]
        chain.append(
            Grant(
                id=uuid4(),
                issuer=prev.subject,
                subject=f"agent:n{i}",
                delegated_from=prev.id,
                constraints=prev.constraints,
            )
        )
    decision = evaluate(make_request(chain[-1]), chain, ALLOW_PAYMENTS, EvaluationContext(now=NOW))
    assert decision.codes == {ReasonCode.CHAIN_TOO_DEEP}


def test_el_emisor_del_hijo_debe_ser_el_sujeto_del_padre() -> None:
    parent = make_grant()
    child = Grant(
        id=uuid4(),
        issuer="agent:otro",
        subject="agent:sub",
        delegated_from=parent.id,
        constraints=parent.constraints,
    )
    decision = evaluate(
        make_request(child), [parent, child], ALLOW_PAYMENTS, EvaluationContext(now=NOW)
    )
    assert decision.codes == {ReasonCode.CHAIN_BROKEN}


def test_una_regla_deny_gana_aunque_vaya_despues() -> None:
    policy = Policy(
        version=1,
        id="p",
        rules=(
            Rule(id="permitir", effect="allow", actions=("payments.*",)),
            Rule(id="prohibir", effect="deny", actions=("payments.create",)),
        ),
    )
    grant = make_grant()
    decision = evaluate(make_request(grant), [grant], policy, EvaluationContext(now=NOW))
    assert decision.outcome is Outcome.DENY
    assert decision.matched_policy == "p/prohibir"


def test_se_aplica_la_primera_regla_allow() -> None:
    policy = Policy(
        version=1,
        id="p",
        rules=(
            Rule(
                id="estricta",
                effect="allow",
                actions=("payments.create",),
                max_amount_per_tx=Decimal("50"),
            ),
            Rule(id="laxa", effect="allow", actions=("payments.*",)),
        ),
    )
    grant = make_grant()
    decision = evaluate(make_request(grant), [grant], policy, EvaluationContext(now=NOW))
    assert decision.codes == {ReasonCode.POLICY_AMOUNT_OVER_LIMIT}
    assert decision.matched_policy == "p/estricta"


def test_aprobacion_obligatoria_por_politica() -> None:
    policy = Policy(
        version=1,
        id="p",
        rules=(
            Rule(
                id="siempre", effect="allow", actions=("payments.*",), always_require_approval=True
            ),
        ),
    )
    grant = make_grant()
    decision = evaluate(make_request(grant), [grant], policy, EvaluationContext(now=NOW))
    assert decision.outcome is Outcome.NEEDS_APPROVAL


def test_la_politica_rechaza_campos_desconocidos_y_limites_en_deny() -> None:
    with pytest.raises(ValidationError):
        parse_policy("version: 1\nid: p\ndefault: allow\n")
    with pytest.raises(ValidationError):
        parse_policy(
            "version: 1\nid: p\nrules:\n"
            "  - {id: r, effect: deny, actions: [a.b], max_amount_per_tx: '5'}\n"
        )
    with pytest.raises(ValidationError):
        parse_policy(
            "version: 1\nid: p\nrules:\n"
            "  - {id: r, effect: allow, actions: [a.b]}\n"
            "  - {id: r, effect: deny, actions: [a.c]}\n"
        )


def test_now_sin_zona_horaria_es_un_error() -> None:
    grant = make_grant()
    with pytest.raises(ValueError, match="zona horaria"):
        evaluate(
            make_request(grant),
            [grant],
            ALLOW_PAYMENTS,
            EvaluationContext(now=datetime(2026, 11, 16, 9, 0)),  # noqa: DTZ001
        )


def test_accion_monetaria_sin_importe_declarado() -> None:
    policy = Policy(
        version=1,
        id="p",
        rules=(Rule(id="pagos", effect="allow", actions=("payments.*",), require_amount=True),),
    )
    grant = make_grant()
    silent = make_request(grant, amount=None, currency=None, args={"amount": "9800"})
    decision = evaluate(silent, [grant], policy, EvaluationContext(now=NOW))
    assert decision.outcome is Outcome.DENY
    assert decision.codes == {ReasonCode.POLICY_AMOUNT_REQUIRED}
    with pytest.raises(ValidationError):
        Rule(id="r", effect="deny", actions=("a.b",), require_amount=True)


@pytest.mark.parametrize("field", ["agent", "action", "counterparty", "context_hash"])
def test_los_campos_de_texto_de_la_peticion_tienen_tope(field: str) -> None:
    with pytest.raises(ValidationError):
        make_request(make_grant(), **{field: "a" * 300})
