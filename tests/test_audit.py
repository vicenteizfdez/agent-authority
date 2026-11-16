from __future__ import annotations

import json
import sqlite3
import subprocess
import threading
from contextlib import closing
from decimal import Decimal
from pathlib import Path

import pytest

from agent_authority.audit.log import (
    GENESIS_HASH,
    Anchor,
    AuditError,
    AuditLog,
    anchor_as_git_tag,
    canonical,
    field_names,
    load_or_create_pepper,
    verify_log,
)
from tests.conftest import NOW

SECRET_IBAN = "ES9900000000000000009999"
PAYLOAD = {
    "action": "payments.create",
    "amount": Decimal("9800.37"),
    "counterparty": SECRET_IBAN,
    "args": {"concept": "factura 42", "urgent": True},
    "currency": None,
}


def fill(log: AuditLog, n: int = 5) -> None:
    for i in range(n):
        log.append("decision", {**PAYLOAD, "n": i}, ts=NOW, public={"outcome": "deny", "i": i})


def sql(path: Path, statement: str, *params: object) -> None:
    with closing(sqlite3.connect(path)) as conn:
        conn.execute(statement, params)
        conn.commit()


def test_log_vacio_y_log_inexistente(audit: AuditLog, tmp_path: Path) -> None:
    result = verify_log(audit.path)
    assert result.ok and result.count == 0 and result.head_hash == GENESIS_HASH
    assert not verify_log(tmp_path / "no-existe.db").ok


def test_cadena_valida(audit: AuditLog) -> None:
    fill(audit)
    events = list(audit.events())
    assert [e.seq for e in events] == [1, 2, 3, 4, 5]
    assert events[0].prev_hash == GENESIS_HASH
    assert all(b.prev_hash == a.hash for a, b in zip(events, events[1:], strict=False))
    result = verify_log(audit.path)
    assert result.ok and result.count == 5 and result.head_hash == events[-1].hash


def test_no_hay_valores_sensibles_en_claro(audit: AuditLog) -> None:
    fill(audit)
    raw = audit.path.read_bytes()
    assert SECRET_IBAN.encode() not in raw
    assert b"9800.37" not in raw
    assert b"factura 42" not in raw
    event = next(iter(audit.events()))
    assert event.fields == (
        "action",
        "amount",
        "args",
        "args.concept",
        "args.urgent",
        "counterparty",
        "n",
    )


def test_el_hash_del_payload_depende_del_pepper(tmp_path: Path) -> None:
    a = AuditLog(tmp_path / "a.db", b"a" * 32)
    b = AuditLog(tmp_path / "b.db", b"b" * 32)
    assert a.payload_hash(PAYLOAD) != b.payload_hash(PAYLOAD)
    assert a.payload_hash(PAYLOAD) == a.payload_hash(dict(reversed(PAYLOAD.items())))


def test_canonicalizacion_rfc_8785() -> None:
    assert (
        canonical({"b": 1, "a": "é", "c": [1.0, None]}) == '{"a":"é","b":1,"c":[1,null]}'.encode()
    )
    assert field_names({"b": {"y": 1, "x": None}, "a": 1}) == ["a", "b", "b.y"]
    with pytest.raises(AuditError):
        canonical({"x": object()})


@pytest.mark.parametrize("seq", [1, 3, 5])
@pytest.mark.parametrize("column", ["body", "hash"])
def test_alterar_un_caracter_hace_fallar_la_verificacion(
    audit: AuditLog, seq: int, column: str
) -> None:
    fill(audit)
    with closing(sqlite3.connect(audit.path)) as conn:
        (value,) = conn.execute(f"SELECT {column} FROM events WHERE seq = ?", (seq,)).fetchone()
    for pos in (0, len(value) // 2, len(value) - 1):
        flipped = value[:pos] + ("0" if value[pos] != "0" else "1") + value[pos + 1 :]
        sql(audit.path, f"UPDATE events SET {column} = ? WHERE seq = ?", flipped, seq)
        result = verify_log(audit.path)
        assert not result.ok
        assert result.first_bad_seq == seq
        sql(audit.path, f"UPDATE events SET {column} = ? WHERE seq = ?", value, seq)
    assert verify_log(audit.path).ok


def test_alterar_un_byte_del_fichero_hace_fallar_la_verificacion(audit: AuditLog) -> None:
    fill(audit)
    original = audit.path.read_bytes()
    needle = b'"outcome":"deny"'
    offsets = [i for i in range(len(original)) if original.startswith(needle, i)]
    assert len(offsets) == 5
    for offset in offsets:
        for delta in (0, 5, len(needle) - 1):
            tampered = bytearray(original)
            tampered[offset + delta] ^= 0x01
            audit.path.write_bytes(bytes(tampered))
            assert not verify_log(audit.path).ok
    audit.path.write_bytes(original)
    assert verify_log(audit.path).ok


def test_reescribir_un_evento_con_hash_recalculado_rompe_el_siguiente(audit: AuditLog) -> None:
    """Quien altera un evento y recalcula su hash queda delatado por el enlace del siguiente."""
    from agent_authority.audit.log import chain_hash

    fill(audit)
    events = list(audit.events())
    with closing(sqlite3.connect(audit.path)) as conn:
        (body,) = conn.execute("SELECT body FROM events WHERE seq = 2").fetchone()
    forged = body.replace('"outcome":"deny"', '"outcome":"allow"')
    new_hash = chain_hash(events[0].hash, forged.encode())
    sql(audit.path, "UPDATE events SET body = ?, hash = ? WHERE seq = 2", forged, new_hash)
    result = verify_log(audit.path)
    assert not result.ok and result.first_bad_seq == 3


def test_borrar_o_reordenar_eventos(audit: AuditLog) -> None:
    fill(audit)
    sql(audit.path, "DELETE FROM events WHERE seq = 3")
    result = verify_log(audit.path)
    assert not result.ok and result.first_bad_seq == 3


def test_truncar_la_cola_solo_se_detecta_con_ancla(audit: AuditLog) -> None:
    fill(audit)
    anchor = audit.head()
    assert anchor.seq == 5
    assert verify_log(audit.path, anchor).ok
    sql(audit.path, "DELETE FROM events WHERE seq >= 4")
    assert verify_log(audit.path).ok  # límite conocido: sin ancla no se ve
    result = verify_log(audit.path, anchor)
    assert not result.ok and "ancla" in (result.error or "")


def test_reescribir_la_historia_entera_se_detecta_con_ancla(
    audit: AuditLog, tmp_path: Path
) -> None:
    fill(audit)
    anchor = audit.head()
    other = AuditLog(tmp_path / "otro.db", b"p" * 32)
    for i in range(5):
        other.append("decision", {"n": i}, ts=NOW, public={"outcome": "allow"})
    assert verify_log(other.path).ok
    assert not verify_log(other.path, anchor).ok
    assert not verify_log(other.path, Anchor(seq=0, hash="f" * 64)).ok


def test_escrituras_concurrentes_no_rompen_la_cadena(audit: AuditLog) -> None:
    errors: list[Exception] = []

    def worker(n: int) -> None:
        try:
            for i in range(10):
                audit.append("decision", {"w": n, "i": i}, ts=NOW)
        except Exception as exc:  # pragma: no cover - solo si falla
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    result = verify_log(audit.path)
    assert result.ok and result.count == 80


def test_pepper_se_crea_una_vez_con_permisos_restringidos(tmp_path: Path) -> None:
    first = load_or_create_pepper(tmp_path / "home")
    assert len(first) == 32
    assert load_or_create_pepper(tmp_path / "home") == first
    assert (tmp_path / "home" / "audit.pepper").stat().st_mode & 0o777 == 0o600
    with pytest.raises(AuditError):
        AuditLog(tmp_path / "x.db", b"corto")


def test_ancla_como_etiqueta_git(
    audit: AuditLog, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fill(audit)
    for var in ("GIT_AUTHOR_NAME", "GIT_COMMITTER_NAME"):
        monkeypatch.setenv(var, "t")
    for var in ("GIT_AUTHOR_EMAIL", "GIT_COMMITTER_EMAIL"):
        monkeypatch.setenv(var, "t@example.invalid")
    repo = tmp_path / "repo"
    repo.mkdir()

    def git(*args: str) -> str:
        done = subprocess.run(  # noqa: S603
            ["git", "-C", str(repo), *args],  # noqa: S607
            check=True,
            capture_output=True,
            text=True,
        )
        return done.stdout

    git("init", "-q")
    git("commit", "-q", "--allow-empty", "-m", "inicio")
    name = anchor_as_git_tag(audit.head(), repo)
    out = git("tag", "-l", "--format=%(contents)", name)
    assert Anchor.model_validate(json.loads(out)) == audit.head()
    with pytest.raises(AuditError):
        anchor_as_git_tag(audit.head(), repo)  # la etiqueta ya existe: no se sobrescribe
