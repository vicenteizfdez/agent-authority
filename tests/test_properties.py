"""Invariantes del motor, comprobados con hypothesis.

1. El hijo nunca amplía al padre.
2. Denegar por defecto.
3. Determinismo.
"""

from __future__ import annotations

from datetime import timedelta
from decimal import Decimal
from uuid import uuid4

from hypothesis import assume, event, given, settings
from hypothesis import strategies as st

from agent_authority.models import (
    Constraint,
    EvaluationContext,
    Outcome,
    ReasonCode,
    Usage,
    action_covers,
    narrowing_violations,
    severity,
)
from agent_authority.policy.engine import evaluate
from agent_authority.policy.model import Policy
from tests import strategies as s

settings.register_profile("default", max_examples=300, deadline=None)
settings.load_profile("default")


# --- 1. El hijo nunca amplía al padre -------------------------------------------------


@given(st.data())
def test_un_hijo_estrechado_no_tiene_violaciones(data: st.DataObject) -> None:
    parent = data.draw(s.constraints())
    child = data.draw(s.narrowed(parent))
    assert narrowing_violations(parent, child) == []


@given(st.data())
def test_la_cadena_nunca_es_mas_permisiva_que_el_padre(data: st.DataObject) -> None:
    """Para cualquier hijo (válido o no), lo que decide la cadena [padre, hijo] es al menos
    tan restrictivo como lo que decidiría el padre solo ante la misma petición."""
    parent = data.draw(s.root_grants())
    child_constraints = data.draw(s.constraints() | s.narrowed(parent.constraints))
    child = s.child_of(parent, uuid4(), data.draw(st.sampled_from(s.AGENTS)), child_constraints)
    # Mitad de las peticiones se construyen para caber en el padre: así la propiedad
    # se ejerce donde importa (el padre permitiría y el hijo no debe ir más allá).
    fitted = s.fitting_requests(parent).map(
        lambda r: r.model_copy(update={"agent": child.subject, "grant_id": child.id})
    )
    request = data.draw(s.requests_for(child) | fitted)
    policy = data.draw(st.just(s.PERMISSIVE_POLICY) | s.policies())
    usage = data.draw(
        st.just({}) | st.fixed_dictionaries({parent.id: s.usages, child.id: s.usages})
    )
    now = data.draw(s.instants | st.just(parent.constraints.not_before))
    ctx = EvaluationContext(now=now, usage=usage)

    via_chain = evaluate(request, [parent, child], policy, ctx)
    as_parent = request.model_copy(update={"agent": parent.subject, "grant_id": parent.id})
    via_parent = evaluate(as_parent, [parent], policy, ctx)

    event(f"padre={via_parent.outcome.value} cadena={via_chain.outcome.value}")
    assert severity(via_chain.outcome) >= severity(via_parent.outcome)


def _widen(data: st.DataObject, parent: Constraint, child: Constraint) -> Constraint:
    """Aplica al hijo una ampliación concreta respecto al padre."""
    kind = data.draw(
        st.sampled_from(
            ["action", "counterparty", "amount", "budget", "approval", "uses", "before", "after"]
        )
    )
    fields = child.model_dump()
    if kind == "action":
        extra = [
            p for p in s.PATTERNS if not any(action_covers(q, p) for q in parent.allowed_actions)
        ]
        assume(extra)
        fields["allowed_actions"] = (*child.allowed_actions, data.draw(st.sampled_from(extra)))
    elif kind == "counterparty":
        extra = [c for c in s.COUNTERPARTIES if c not in parent.allowed_counterparties]
        assume(extra)
        fields["allowed_counterparties"] = (
            *child.allowed_counterparties,
            data.draw(st.sampled_from(extra)),
        )
    elif kind == "amount":
        base = parent.max_amount_per_tx or Decimal("0")
        fields["max_amount_per_tx"] = base + Decimal("0.01")
        fields["currency"] = parent.currency or "EUR"
    elif kind == "budget":
        assume(parent.daily_budget is not None)
        assert parent.daily_budget is not None
        fields["daily_budget"] = parent.daily_budget + Decimal("0.01")
        fields["currency"] = parent.currency
    elif kind == "approval":
        assume(parent.require_approval_over is not None)
        assert parent.require_approval_over is not None
        fields["require_approval_over"] = parent.require_approval_over + Decimal("0.01")
        fields["currency"] = parent.currency
    elif kind == "uses":
        assume(parent.max_uses is not None)
        assert parent.max_uses is not None
        fields["max_uses"] = parent.max_uses + 1
    elif kind == "before":
        fields["not_before"] = parent.not_before - timedelta(minutes=1)
    else:
        fields["not_after"] = parent.not_after + timedelta(minutes=1)
    return Constraint.model_validate(fields)


@given(st.data())
def test_cualquier_ampliacion_se_detecta_y_se_deniega(data: st.DataObject) -> None:
    parent = data.draw(s.root_grants())
    widened = _widen(data, parent.constraints, data.draw(s.narrowed(parent.constraints)))
    assert narrowing_violations(parent.constraints, widened) != []

    child = s.child_of(parent, uuid4(), data.draw(st.sampled_from(s.AGENTS)), widened)
    request = data.draw(s.requests_for(child))
    ctx = EvaluationContext(now=data.draw(s.instants))
    decision = evaluate(request, [parent, child], s.PERMISSIVE_POLICY, ctx)

    assert decision.outcome is Outcome.DENY
    assert ReasonCode.DELEGATION_WIDENS in decision.codes


# --- 2. Denegar por defecto ------------------------------------------------------------


@given(st.data())
def test_sin_grant_siempre_se_deniega(data: st.DataObject) -> None:
    grant = data.draw(s.root_grants())
    request = data.draw(s.requests_for(grant))
    policy = data.draw(st.just(s.PERMISSIVE_POLICY) | s.policies())
    decision = evaluate(request, [], policy, EvaluationContext(now=data.draw(s.instants)))
    assert decision.outcome is Outcome.DENY
    assert ReasonCode.NO_GRANT in decision.codes


@given(st.data())
def test_con_politica_vacia_siempre_se_deniega(data: st.DataObject) -> None:
    grant = data.draw(s.root_grants())
    request = data.draw(s.requests_for(grant))
    empty = Policy(version=1, id="vacia")
    decision = evaluate(request, [grant], empty, EvaluationContext(now=data.draw(s.instants)))
    assert decision.outcome is Outcome.DENY
    assert ReasonCode.POLICY_NO_MATCH in decision.codes


@given(st.data())
def test_un_grant_ajeno_no_autoriza(data: st.DataObject) -> None:
    grant = data.draw(s.root_grants())
    other = data.draw(s.root_grants())
    assume(other.id != grant.id)
    request = data.draw(s.requests_for(other))
    ctx = EvaluationContext(now=data.draw(s.instants))
    decision = evaluate(request, [grant], s.PERMISSIVE_POLICY, ctx)
    assert decision.outcome is Outcome.DENY


@given(st.data())
def test_allow_implica_que_todo_esta_concedido_explicitamente(data: st.DataObject) -> None:
    """Oráculo independiente: si sale allow, cada condición se cumple en el grant."""
    grant = data.draw(s.root_grants())
    request = data.draw(s.requests_for(grant) | s.fitting_requests(grant))
    usage = data.draw(s.usages | st.just(Usage()))
    now = data.draw(s.instants | st.just(grant.constraints.not_before))
    ctx = EvaluationContext(now=now, usage={grant.id: usage})
    decision = evaluate(request, [grant], s.PERMISSIVE_POLICY, ctx)
    event(f"outcome={decision.outcome.value}")
    if decision.outcome is not Outcome.ALLOW:
        return

    c = grant.constraints
    assert c.not_before <= now < c.not_after
    assert any(action_covers(p, request.action) for p in c.allowed_actions)
    assert request.counterparty is None or request.counterparty in c.allowed_counterparties
    assert c.max_uses is None or usage.uses < c.max_uses
    if request.amount is not None:
        assert request.counterparty is not None
        assert request.currency is not None and request.currency == c.currency
        assert c.max_amount_per_tx is not None and request.amount <= c.max_amount_per_tx
        assert c.daily_budget is None or usage.spent_today + request.amount <= c.daily_budget
        assert c.require_approval_over is None or request.amount <= c.require_approval_over


@given(st.data())
def test_el_allow_es_alcanzable(data: st.DataObject) -> None:
    """Evita que las propiedades anteriores se cumplan en vacío."""
    grant = data.draw(s.root_grants())
    actions = s.concrete_actions(grant.constraints)
    assume(actions)
    request = data.draw(s.requests_for(grant)).model_copy(
        update={
            "action": data.draw(st.sampled_from(actions)),
            "amount": None,
            "counterparty": None,
        }
    )
    ctx = EvaluationContext(now=grant.constraints.not_before)
    decision = evaluate(request, [grant], s.PERMISSIVE_POLICY, ctx)
    assert decision.outcome is Outcome.ALLOW
    assert decision.codes == {ReasonCode.ALLOWED}


# --- 3. Determinismo -------------------------------------------------------------------


@given(st.data())
def test_misma_entrada_misma_decision(data: st.DataObject) -> None:
    parent = data.draw(s.root_grants())
    child = s.child_of(parent, uuid4(), "agent:b", data.draw(s.constraints()))
    request = data.draw(s.requests_for(child))
    policy = data.draw(s.policies())
    ctx = EvaluationContext(now=data.draw(s.instants), usage={parent.id: data.draw(s.usages)})
    assert evaluate(request, [parent, child], policy, ctx) == evaluate(
        request, [parent, child], policy, ctx
    )
