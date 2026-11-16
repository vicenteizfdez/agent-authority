"""Fixtures compartidas. Las claves se generan en cada ejecución: no hay secretos en el repo."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from uuid import uuid4

import pytest
from joserfc.jwk import OKPKey

from agent_authority.audit.log import AuditLog
from agent_authority.grants.keys import KeyStore, generate_signing_key
from agent_authority.models import ActionRequest, Constraint, Grant

NOW = datetime(2026, 11, 16, 9, 0, tzinfo=UTC)
ISSUER = "grant-service-test"


@pytest.fixture(scope="session")
def signing_key() -> OKPKey:
    return generate_signing_key()


@pytest.fixture(scope="session")
def keystore(signing_key: OKPKey) -> KeyStore:
    return KeyStore([signing_key])


@pytest.fixture
def audit(tmp_path: Path) -> AuditLog:
    return AuditLog(tmp_path / "audit.db", b"p" * 32)


def root_grant(**overrides: object) -> Grant:
    fields: dict[str, object] = {
        "allowed_actions": ("payments.create", "mcp.files.read"),
        "allowed_counterparties": ("ES01",),
        "currency": "EUR",
        "max_amount_per_tx": Decimal("500"),
        "not_before": NOW - timedelta(minutes=30),
        "not_after": NOW + timedelta(minutes=30),
    }
    fields.update(overrides)
    return Grant(
        id=uuid4(),
        issuer="user:laura",
        subject="agent:ap",
        constraints=Constraint.model_validate(fields),
    )


def child_grant(parent: Grant, **overrides: object) -> Grant:
    fields = parent.constraints.model_dump()
    fields.update(overrides)
    return Grant(
        id=uuid4(),
        issuer=parent.subject,
        subject="agent:sub",
        delegated_from=parent.id,
        constraints=Constraint.model_validate(fields),
    )


def payment(grant: Grant, **overrides: object) -> ActionRequest:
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
