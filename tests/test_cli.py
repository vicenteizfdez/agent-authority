"""Flujo completo por la CLI, con AA_HOME en un directorio temporal."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from agent_authority.cli import app

REPO = Path(__file__).parent.parent
POLICY = REPO / "examples" / "payments_demo" / "policy.yaml"


@pytest.fixture
def cli(tmp_path: Path) -> CliRunner:
    return CliRunner(env={"AA_HOME": str(tmp_path / "home")})


def write_grant(path: Path, **constraints: object) -> Path:
    now = datetime.now(UTC)
    base: dict[str, object] = {
        "allowed_actions": ["payments.create", "mcp.files.read"],
        "allowed_counterparties": ["ES00 0000 0000 0000 0000 0001"],
        "currency": "EUR",
        "max_amount_per_tx": "500",
        "not_before": (now - timedelta(minutes=1)).isoformat(),
        "not_after": (now + timedelta(minutes=30)).isoformat(),
    }
    base.update(constraints)
    path.write_text(
        yaml.safe_dump({"issuer": "user:laura", "subject": "agent:ap-bot", "constraints": base}),
        encoding="utf-8",
    )
    return path


def write_request(path: Path, grant_id: str, **fields: object) -> Path:
    base: dict[str, object] = {
        "agent": "agent:ap-bot",
        "grant_id": grant_id,
        "action": "payments.create",
        "amount": "120",
        "currency": "EUR",
        "counterparty": "ES00 0000 0000 0000 0000 0001",
    }
    base.update(fields)
    path.write_text(yaml.safe_dump(base), encoding="utf-8")
    return path


def test_flujo_completo(cli: CliRunner, tmp_path: Path) -> None:
    assert cli.invoke(app, ["keys", "generate"]).exit_code == 0

    issued = cli.invoke(app, ["grant", "issue", str(write_grant(tmp_path / "grant.yaml"))])
    assert issued.exit_code == 0, issued.output
    token_file = tmp_path / "token.jwt"
    token_file.write_text(issued.stdout.strip(), encoding="utf-8")

    shown = cli.invoke(app, ["grant", "show", str(token_file)])
    assert shown.exit_code == 0, shown.output
    grant_id = json.loads(shown.stdout)[0]["id"]

    common = ["decide", "--token", str(token_file), "--policy", str(POLICY), "--request"]
    ok = cli.invoke(app, [*common, str(write_request(tmp_path / "ok.yaml", grant_id))])
    assert ok.exit_code == 0, ok.output
    assert json.loads(ok.stdout)["outcome"] == "allow"

    attack = write_request(
        tmp_path / "attack.yaml", grant_id, amount="9800", counterparty="XX99 0000 6666"
    )
    denied = cli.invoke(app, [*common, str(attack)])
    assert denied.exit_code == 1
    codes = {r["code"] for r in json.loads(denied.stdout)["reasons"]}
    assert {"AMOUNT_OVER_TX_LIMIT", "COUNTERPARTY_NOT_ALLOWED"} <= codes

    approval = write_request(tmp_path / "approval.yaml", grant_id, amount="350")
    assert cli.invoke(app, [*common, str(approval)]).exit_code == 2

    verified = cli.invoke(app, ["audit", "verify"])
    assert verified.exit_code == 0 and "OK: 3 eventos" in verified.stdout

    anchor_file = tmp_path / "anchor.json"
    assert cli.invoke(app, ["audit", "anchor", "--out", str(anchor_file)]).exit_code == 0
    assert json.loads(anchor_file.read_text(encoding="utf-8"))["seq"] == 3
    assert cli.invoke(app, ["audit", "verify", "--anchor", str(anchor_file)]).exit_code == 0

    db = tmp_path / "home" / "audit.db"
    with closing(sqlite3.connect(db)) as conn:
        conn.execute(
            'UPDATE events SET body = replace(body, \'"outcome":"deny"\', \'"outcome":"allow"\')'
        )
        conn.commit()
    tampered = cli.invoke(app, ["audit", "verify"])
    assert tampered.exit_code == 1
    assert "manipulado" in tampered.output
    assert cli.invoke(app, ["audit", "anchor"]).exit_code == 1


def test_delegacion_por_cli(cli: CliRunner, tmp_path: Path) -> None:
    cli.invoke(app, ["keys", "generate"])
    parent = cli.invoke(app, ["grant", "issue", str(write_grant(tmp_path / "p.yaml"))])
    parent_file = tmp_path / "parent.jwt"
    parent_file.write_text(parent.stdout.strip(), encoding="utf-8")

    def child(name: str, **constraints: object) -> Path:
        path = write_grant(tmp_path / name, **constraints)
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        data.update(issuer="agent:ap-bot", subject="agent:ocr-bot")
        path.write_text(yaml.safe_dump(data), encoding="utf-8")
        return path

    window = yaml.safe_load((tmp_path / "p.yaml").read_text(encoding="utf-8"))["constraints"]
    same_window = {"not_before": window["not_before"], "not_after": window["not_after"]}

    narrower = child(
        "c.yaml",
        allowed_actions=["mcp.files.read"],
        allowed_counterparties=[],
        max_amount_per_tx=None,
        currency=None,
        **same_window,
    )
    ok = cli.invoke(app, ["grant", "issue", str(narrower), "--parent", str(parent_file)])
    assert ok.exit_code == 0, ok.output

    wider = child("w.yaml", max_amount_per_tx="5000", **same_window)
    bad = cli.invoke(app, ["grant", "issue", str(wider), "--parent", str(parent_file)])
    assert bad.exit_code == 1
    assert "max_amount_per_tx" in bad.output


def test_errores_de_uso(cli: CliRunner, tmp_path: Path) -> None:
    no_key = cli.invoke(app, ["grant", "issue", str(write_grant(tmp_path / "g.yaml"))])
    assert no_key.exit_code == 1
    assert cli.invoke(app, ["audit", "verify"]).exit_code == 1  # todavía no hay registro
    garbage = tmp_path / "t.jwt"
    garbage.write_text("no-es-un-token", encoding="utf-8")
    assert cli.invoke(app, ["grant", "show", str(garbage)]).exit_code == 1


def test_policy_test_sobre_el_escenario_ancla(cli: CliRunner) -> None:
    result = cli.invoke(
        app, ["policy", "test", str(REPO / "examples" / "payments_demo" / "anchor_cases.yaml")]
    )
    assert result.exit_code == 0, result.output
    assert "19/19 casos correctos" in result.stdout
