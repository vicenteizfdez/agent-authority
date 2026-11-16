"""Estrategias de hypothesis. Universos pequeños a propósito, para que haya colisiones."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from decimal import Decimal
from uuid import UUID

from hypothesis import strategies as st

from agent_authority.models import (
    ActionRequest,
    Constraint,
    Grant,
    Usage,
    action_covers,
)
from agent_authority.policy.model import Policy, Rule

ACTIONS = ["payments.create", "payments.refund", "mcp.files.read", "mcp.files.write", "mail.send"]
PATTERNS = [*ACTIONS, "payments.*", "mcp.files.*", "mcp.*"]
COUNTERPARTIES = ["ES01", "ES02", "ES03", "HOST.EXAMPLE"]
CURRENCIES = ["EUR", "USD"]
AGENTS = ["agent:a", "agent:b", "agent:c"]
T0 = datetime(2026, 1, 1, tzinfo=UTC)
HORIZON_MIN = 240

amounts = st.decimals(min_value=Decimal("0.01"), max_value=Decimal("1000"), places=2)
budgets = st.decimals(min_value=Decimal("0"), max_value=Decimal("3000"), places=2)
instants = st.integers(min_value=0, max_value=HORIZON_MIN).map(lambda m: T0 + timedelta(minutes=m))
uuids = st.uuids(version=4)

PERMISSIVE_POLICY = Policy(
    version=1,
    id="permisiva",
    rules=(Rule(id="todo", effect="allow", actions=("payments.*", "mcp.*", "mail.*")),),
)


@st.composite
def constraints(draw: st.DrawFn) -> Constraint:
    start = draw(st.integers(min_value=0, max_value=HORIZON_MIN - 1))
    end = draw(st.integers(min_value=start + 1, max_value=HORIZON_MIN))
    max_tx = draw(st.none() | amounts)
    daily = draw(st.none() | budgets)
    approval = draw(st.none() | budgets)
    monetary = any(v is not None for v in (max_tx, daily, approval))
    currency = draw(st.sampled_from(CURRENCIES)) if monetary else draw(st.none() | st.just("EUR"))
    return Constraint(
        allowed_actions=tuple(draw(st.lists(st.sampled_from(PATTERNS), unique=True, max_size=4))),
        allowed_counterparties=tuple(
            draw(st.lists(st.sampled_from(COUNTERPARTIES), unique=True, max_size=4))
        ),
        max_amount_per_tx=max_tx,
        daily_budget=daily,
        currency=currency,
        require_approval_over=approval,
        not_before=T0 + timedelta(minutes=start),
        not_after=T0 + timedelta(minutes=end),
        max_uses=draw(st.none() | st.integers(min_value=1, max_value=5)),
    )


def _at_most(limit: Decimal) -> st.SearchStrategy[Decimal]:
    return st.decimals(min_value=Decimal("0"), max_value=limit, places=2)


@st.composite
def narrowed(draw: st.DrawFn, parent: Constraint) -> Constraint:
    """Un constraint que, por construcción, solo restringe a `parent`."""
    total = int((parent.not_after - parent.not_before).total_seconds() // 60)
    start = draw(st.integers(min_value=0, max_value=total - 1))
    end = draw(st.integers(min_value=start + 1, max_value=total))

    has_money = parent.currency is not None
    max_tx: Decimal | None = None
    if parent.max_amount_per_tx is not None and draw(st.booleans()):
        max_tx = draw(
            st.decimals(min_value=Decimal("0.01"), max_value=parent.max_amount_per_tx, places=2)
        )

    daily: Decimal | None
    if parent.daily_budget is not None:
        daily = draw(st.none() | _at_most(parent.daily_budget)) if has_money else None
    else:
        daily = draw(st.none() | budgets) if has_money else None

    approval: Decimal | None
    if parent.require_approval_over is not None:
        approval = draw(st.none() | _at_most(parent.require_approval_over))
    else:
        approval = draw(st.none() | budgets) if has_money else None

    max_uses: int | None
    if parent.max_uses is not None:
        max_uses = draw(st.none() | st.integers(min_value=1, max_value=parent.max_uses))
    else:
        max_uses = draw(st.none() | st.integers(min_value=1, max_value=5))

    monetary = any(v is not None for v in (max_tx, daily, approval))
    actions = (
        draw(st.lists(st.sampled_from(parent.allowed_actions), unique=True))
        if (parent.allowed_actions)
        else []
    )
    parties = (
        draw(st.lists(st.sampled_from(parent.allowed_counterparties), unique=True))
        if (parent.allowed_counterparties)
        else []
    )
    return Constraint(
        allowed_actions=tuple(actions),
        allowed_counterparties=tuple(parties),
        max_amount_per_tx=max_tx,
        daily_budget=daily,
        currency=parent.currency if monetary else draw(st.none() | st.just(parent.currency)),
        require_approval_over=approval,
        not_before=parent.not_before + timedelta(minutes=start),
        not_after=parent.not_before + timedelta(minutes=end),
        max_uses=max_uses,
    )


@st.composite
def root_grants(draw: st.DrawFn) -> Grant:
    return Grant(
        id=draw(uuids),
        issuer="user:root",
        subject=draw(st.sampled_from(AGENTS)),
        constraints=draw(constraints()),
    )


def child_of(parent: Grant, grant_id: UUID, subject: str, c: Constraint) -> Grant:
    return Grant(
        id=grant_id, issuer=parent.subject, subject=subject, delegated_from=parent.id, constraints=c
    )


@st.composite
def requests_for(draw: st.DrawFn, grant: Grant) -> ActionRequest:
    """Petición dirigida a `grant` y presentada por su sujeto; el resto es libre."""
    amount = draw(st.none() | amounts)
    return ActionRequest(
        agent=grant.subject,
        grant_id=grant.id,
        action=draw(st.sampled_from(ACTIONS)),
        amount=amount,
        currency=draw(st.none() | st.sampled_from(CURRENCIES)),
        counterparty=draw(st.none() | st.sampled_from(COUNTERPARTIES)),
        request_id=draw(uuids),
        ts=draw(instants),
    )


@st.composite
def fitting_requests(draw: st.DrawFn, grant: Grant) -> ActionRequest:
    """Petición construida para caber en `grant` casi siempre (hace alcanzable el allow)."""
    c = grant.constraints
    actions = concrete_actions(c) or ACTIONS
    amount: Decimal | None = None
    if c.max_amount_per_tx is not None and c.allowed_counterparties and draw(st.booleans()):
        amount = draw(
            st.decimals(min_value=Decimal("0.01"), max_value=c.max_amount_per_tx, places=2)
        )
    return ActionRequest(
        agent=grant.subject,
        grant_id=grant.id,
        action=draw(st.sampled_from(actions)),
        amount=amount,
        currency=c.currency if amount is not None else None,
        counterparty=draw(st.sampled_from(c.allowed_counterparties))
        if amount is not None
        else None,
        request_id=draw(uuids),
        ts=c.not_before,
    )


usages = st.builds(Usage, spent_today=budgets, uses=st.integers(min_value=0, max_value=6))


@st.composite
def policies(draw: st.DrawFn) -> Policy:
    n = draw(st.integers(min_value=0, max_value=4))
    rules = []
    for i in range(n):
        effect = draw(st.sampled_from(["allow", "allow", "deny"]))
        actions = tuple(
            draw(st.lists(st.sampled_from(PATTERNS), unique=True, min_size=1, max_size=3))
        )
        if effect == "deny":
            rules.append(Rule(id=f"r{i}", effect="deny", actions=actions))
        else:
            rules.append(
                Rule(
                    id=f"r{i}",
                    effect="allow",
                    actions=actions,
                    counterparties=draw(
                        st.none()
                        | st.lists(st.sampled_from(COUNTERPARTIES), unique=True).map(tuple)
                    ),
                    max_amount_per_tx=draw(st.none() | amounts),
                    currency=draw(st.none() | st.sampled_from(CURRENCIES)),
                    require_approval_over=draw(st.none() | budgets),
                    always_require_approval=draw(st.booleans()),
                )
            )
    return Policy(version=1, id="aleatoria", rules=tuple(rules))


def concrete_actions(c: Constraint) -> list[str]:
    return [a for a in ACTIONS if any(action_covers(p, a) for p in c.allowed_actions)]
