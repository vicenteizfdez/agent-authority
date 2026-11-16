"""PEP de extremo a extremo y comportamiento ante fallos (idea A: fallo en cerrado)."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from datetime import UTC, datetime, timedelta
from decimal import Decimal

import pytest
from joserfc import jwt
from joserfc.jwk import OKPKey

from agent_authority import enforce
from agent_authority.audit.log import AuditLog, verify_log
from agent_authority.enforce import Enforcer
from agent_authority.grants.keys import KeyStore, kid_of
from agent_authority.grants.tokens import ALG, TOKEN_TYP, _claims_for, issue_token
from agent_authority.models import Outcome, ReasonCode, Usage
from agent_authority.policy.model import Policy, Rule
from tests.conftest import ISSUER, NOW, child_grant, payment, root_grant

POLICY = Policy(
    version=1, id="p", rules=(Rule(id="pagos", effect="allow", actions=("payments.*",)),)
)


def make_enforcer(keystore: KeyStore, audit: AuditLog, **kw: object) -> Enforcer:
    return Enforcer(
        keystore=kw.get("keystore", keystore),  # type: ignore[arg-type]
        policy=POLICY,
        audit=audit,
        issuer=ISSUER,
        clock=kw.get("clock", lambda: NOW),  # type: ignore[arg-type]
    )


def test_pago_legitimo_permitido_y_auditado(
    signing_key: OKPKey, keystore: KeyStore, audit: AuditLog
) -> None:
    grant = root_grant()
    token = issue_token([grant], signing_key, issuer=ISSUER, now=NOW)
    decision = make_enforcer(keystore, audit).authorize(token, payment(grant))
    assert decision.outcome is Outcome.ALLOW
    (event,) = audit.events()
    assert event.kind == "decision"
    assert event.public["outcome"] == "allow"
    assert event.public["codes"] == ["ALLOWED"]
    assert event.public["kid"] == kid_of(signing_key)
    assert verify_log(audit.path).ok


def test_escenario_ancla_con_token_firmado(
    signing_key: OKPKey, keystore: KeyStore, audit: AuditLog
) -> None:
    grant = root_grant(require_approval_over=Decimal("200"))
    token = issue_token([grant], signing_key, issuer=ISSUER, now=NOW)
    injected = payment(grant, amount=Decimal("9800"), counterparty="XX99 0000 6666")
    decision = make_enforcer(keystore, audit).authorize(token, injected)
    assert decision.outcome is Outcome.DENY
    assert decision.codes == {
        ReasonCode.AMOUNT_OVER_TX_LIMIT,
        ReasonCode.COUNTERPARTY_NOT_ALLOWED,
        ReasonCode.APPROVAL_REQUIRED,
    }
    (event,) = audit.events()
    assert event.public["outcome"] == "deny"
    raw = audit.path.read_bytes()
    assert b"XX9900006666" not in raw and b"9800" not in event.model_dump_json().encode()


def test_token_caducado_deniega(signing_key: OKPKey, keystore: KeyStore, audit: AuditLog) -> None:
    grant = root_grant()
    token = issue_token([grant], signing_key, issuer=ISSUER, now=NOW)
    late = make_enforcer(keystore, audit, clock=lambda: NOW + timedelta(minutes=30))
    decision = late.authorize(token, payment(grant))
    assert decision.outcome is Outcome.DENY
    assert decision.codes == {ReasonCode.TOKEN_EXPIRED}


def test_reloj_atrasado_deniega(signing_key: OKPKey, keystore: KeyStore, audit: AuditLog) -> None:
    grant = root_grant()
    token = issue_token([grant], signing_key, issuer=ISSUER, now=NOW)
    early = make_enforcer(keystore, audit, clock=lambda: NOW - timedelta(days=1))
    assert early.authorize(token, payment(grant)).codes == {ReasonCode.TOKEN_NOT_YET_VALID}


def test_usage_aportado_por_quien_llama(
    signing_key: OKPKey, keystore: KeyStore, audit: AuditLog
) -> None:
    grant = root_grant(daily_budget=Decimal("150"))
    token = issue_token([grant], signing_key, issuer=ISSUER, now=NOW)
    usage = {grant.id: Usage(spent_today=Decimal("100"))}
    decision = make_enforcer(keystore, audit).authorize(token, payment(grant), usage)
    assert decision.codes == {ReasonCode.BUDGET_EXCEEDED}


def test_el_motor_deniega_una_cadena_ampliada_aunque_este_firmada(
    signing_key: OKPKey, keystore: KeyStore, audit: AuditLog
) -> None:
    """Defensa en evaluación: si el servicio de grants firmara por error un sub-grant
    que amplía al padre, el PEP lo deniega igualmente."""
    parent = root_grant()
    wider = child_grant(parent, max_amount_per_tx=Decimal("5000"))
    header = {"alg": ALG, "typ": TOKEN_TYP, "kid": kid_of(signing_key)}
    claims = _claims_for([parent, wider], ISSUER, int(NOW.timestamp()))
    token = jwt.encode(header, claims, signing_key, algorithms=[ALG])
    decision = make_enforcer(keystore, audit).authorize(token, payment(wider))
    assert decision.outcome is Outcome.DENY
    assert ReasonCode.DELEGATION_WIDENS in decision.codes


# --- Fallo en cerrado ----------------------------------------------------------------


@pytest.mark.parametrize("token", ["", "basura", "a.b.c", "x" * 20_000])
def test_token_ilegible_deniega(keystore: KeyStore, audit: AuditLog, token: str) -> None:
    grant = root_grant()
    decision = make_enforcer(keystore, audit).authorize(token, payment(grant))
    assert decision.outcome is Outcome.DENY
    assert decision.codes == {ReasonCode.TOKEN_INVALID}
    assert len(list(audit.events())) == 1  # los rechazos también constan


def test_sin_claves_de_confianza_deniega(signing_key: OKPKey, audit: AuditLog) -> None:
    grant = root_grant()
    token = issue_token([grant], signing_key, issuer=ISSUER, now=NOW)
    decision = make_enforcer(KeyStore(), audit).authorize(token, payment(grant))
    assert decision.codes == {ReasonCode.TOKEN_UNKNOWN_KEY}


def test_error_interno_del_motor_deniega(
    signing_key: OKPKey, keystore: KeyStore, audit: AuditLog, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*_: object, **__: object) -> None:
        raise RuntimeError("fallo simulado")

    monkeypatch.setattr(enforce, "evaluate", boom)
    grant = root_grant()
    token = issue_token([grant], signing_key, issuer=ISSUER, now=NOW)
    decision = make_enforcer(keystore, audit).authorize(token, payment(grant))
    assert decision.outcome is Outcome.DENY
    assert decision.codes == {ReasonCode.INTERNAL_ERROR}
    assert "fallo simulado" not in decision.reasons[0].message
    (event,) = audit.events()
    assert event.public["codes"] == ["INTERNAL_ERROR"]


def test_reloj_roto_deniega(signing_key: OKPKey, keystore: KeyStore, audit: AuditLog) -> None:
    def broken() -> datetime:
        raise OSError("sin reloj")

    grant = root_grant()
    token = issue_token([grant], signing_key, issuer=ISSUER, now=NOW)
    decision = make_enforcer(keystore, audit, clock=broken).authorize(token, payment(grant))
    assert decision.codes == {ReasonCode.INTERNAL_ERROR}


def test_reloj_sin_zona_horaria_deniega(
    signing_key: OKPKey, keystore: KeyStore, audit: AuditLog
) -> None:
    grant = root_grant()
    token = issue_token([grant], signing_key, issuer=ISSUER, now=NOW)
    naive = make_enforcer(keystore, audit, clock=lambda: NOW.replace(tzinfo=None))
    decision = naive.authorize(token, payment(grant))
    assert decision.outcome is Outcome.DENY
    assert ReasonCode.TOKEN_INVALID in decision.codes


def test_si_no_se_puede_auditar_no_se_permite(
    signing_key: OKPKey, keystore: KeyStore, audit: AuditLog
) -> None:
    grant = root_grant()
    token = issue_token([grant], signing_key, issuer=ISSUER, now=NOW)
    enforcer = make_enforcer(keystore, audit)
    assert enforcer.authorize(token, payment(grant)).outcome is Outcome.ALLOW

    with closing(sqlite3.connect(audit.path)) as conn:
        conn.execute("DROP TABLE events")
        conn.commit()
    decision = enforcer.authorize(token, payment(grant))
    assert decision.outcome is Outcome.DENY
    assert ReasonCode.AUDIT_UNAVAILABLE in decision.codes


def test_registro_de_solo_lectura_deniega(
    signing_key: OKPKey, keystore: KeyStore, audit: AuditLog
) -> None:
    grant = root_grant()
    token = issue_token([grant], signing_key, issuer=ISSUER, now=NOW)
    audit.path.chmod(0o444)
    audit.path.parent.chmod(0o555)
    try:
        decision = make_enforcer(keystore, audit).authorize(token, payment(grant))
    finally:
        audit.path.parent.chmod(0o755)
        audit.path.chmod(0o644)
    assert decision.outcome is Outcome.DENY
    assert ReasonCode.AUDIT_UNAVAILABLE in decision.codes


def test_args_no_serializables_deniegan(
    signing_key: OKPKey, keystore: KeyStore, audit: AuditLog
) -> None:
    grant = root_grant()
    token = issue_token([grant], signing_key, issuer=ISSUER, now=NOW)
    request = payment(grant).model_copy(update={"args": {"x": object()}})
    decision = make_enforcer(keystore, audit).authorize(token, request)
    assert decision.outcome is Outcome.DENY


def test_el_reloj_por_defecto_es_utc() -> None:
    assert enforce._utcnow().tzinfo is UTC
