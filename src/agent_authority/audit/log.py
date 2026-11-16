"""Registro de auditoría: cadena de hashes sobre SQLite.

Cada evento guarda un cuerpo en JSON canónico (RFC 8785) y su hash:

    hash = SHA-256( bytes(prev_hash) || cuerpo_canónico )

El cuerpo no contiene valores sensibles: del `payload` solo se guardan los nombres de
campo y un HMAC-SHA256 con un pepper local (un hash sin clave de un importe o de un IBAN
se adivina por fuerza bruta). Los metadatos de `public` sí van en claro: identificadores,
resultado y códigos de motivo.

Verificar la cadena no necesita el pepper. Detecta cambios, inserciones y borrados
intermedios. Un borrado de los últimos eventos solo se detecta contra un ancla
(`Anchor`) guardada fuera del alcance de quien pueda escribir en el log.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import subprocess
from collections.abc import Iterator, Mapping
from contextlib import closing
from datetime import datetime
from decimal import Decimal
from pathlib import Path
from typing import Any
from uuid import UUID

import rfc8785
from pydantic import AwareDatetime, BaseModel, ConfigDict

GENESIS_HASH = "0" * 64
_SAFE_INT = 2**53 - 1
_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    seq  INTEGER PRIMARY KEY,
    body TEXT NOT NULL,
    hash TEXT NOT NULL
)
"""


class AuditError(Exception):
    """No se pudo escribir o leer el registro."""


class AuditEvent(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    seq: int
    ts: AwareDatetime
    kind: str
    payload_hash: str
    fields: tuple[str, ...]
    public: dict[str, Any]
    prev_hash: str
    hash: str


class Anchor(BaseModel):
    """Compromiso con el estado del log en un momento dado."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    seq: int
    hash: str


class VerifyResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    ok: bool
    count: int
    head_hash: str
    first_bad_seq: int | None = None
    error: str | None = None


def _jsonable(value: Any) -> Any:
    """Reduce a tipos que RFC 8785 sabe canonizar. Lo desconocido es un error."""
    if value is None or isinstance(value, (bool, str)):
        return value
    if isinstance(value, int):
        return value if abs(value) <= _SAFE_INT else str(value)
    if isinstance(value, float):
        return value
    if isinstance(value, (Decimal, UUID)):
        return str(value)
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, Mapping):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        items = [_jsonable(v) for v in value]
        return sorted(items, key=repr) if isinstance(value, (set, frozenset)) else items
    raise AuditError(f"tipo no serializable en auditoría: {type(value).__name__}")


def canonical(value: Any) -> bytes:
    return rfc8785.dumps(_jsonable(value))


def field_names(payload: Mapping[str, Any], prefix: str = "") -> list[str]:
    """Nombres de los campos presentes (no nulos), con los anidados como `a.b`."""
    out: list[str] = []
    for key in sorted(payload):
        value = payload[key]
        if value is None:
            continue
        name = f"{prefix}{key}"
        out.append(name)
        if isinstance(value, Mapping):
            out.extend(field_names(value, prefix=f"{name}."))
    return out


def chain_hash(prev_hash: str, body: bytes) -> str:
    return hashlib.sha256(bytes.fromhex(prev_hash) + body).hexdigest()


def load_or_create_pepper(directory: Path) -> bytes:
    """Pepper local para los HMAC del payload. Se crea con permisos 0600."""
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = directory / "audit.pepper"
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        data = path.read_bytes()
        if len(data) < 32:
            raise AuditError("el pepper de auditoría está dañado") from None
        return data
    pepper = secrets.token_bytes(32)
    with os.fdopen(fd, "wb") as fh:
        fh.write(pepper)
    return pepper


class AuditLog:
    def __init__(self, path: Path, pepper: bytes) -> None:
        if len(pepper) < 32:
            raise AuditError("el pepper debe tener al menos 32 bytes")
        self._path = path
        self._pepper = pepper
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with closing(self._connect()) as conn:
                conn.execute(_SCHEMA)
        except (OSError, sqlite3.Error) as exc:
            raise AuditError(f"no se puede abrir el registro: {exc}") from exc

    @property
    def path(self) -> Path:
        return self._path

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._path, isolation_level=None, timeout=10)
        conn.execute("PRAGMA synchronous=FULL")
        return conn

    def payload_hash(self, payload: Mapping[str, Any]) -> str:
        return hmac.new(self._pepper, canonical(payload), hashlib.sha256).hexdigest()

    def append(
        self,
        kind: str,
        payload: Mapping[str, Any],
        *,
        ts: datetime,
        public: Mapping[str, Any] | None = None,
    ) -> AuditEvent:
        """Añade un evento de forma atómica y devuelve el evento escrito."""
        if ts.tzinfo is None:
            raise AuditError("ts debe llevar zona horaria")
        base = {
            "ts": ts.isoformat(),
            "kind": kind,
            "payload_hash": self.payload_hash(payload),
            "fields": field_names(payload),
            "public": _jsonable(dict(public or {})),
        }
        try:
            with closing(self._connect()) as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    row = conn.execute(
                        "SELECT seq, hash FROM events ORDER BY seq DESC LIMIT 1"
                    ).fetchone()
                    seq, prev_hash = (row[0] + 1, row[1]) if row else (1, GENESIS_HASH)
                    body = canonical({**base, "seq": seq, "prev_hash": prev_hash})
                    digest = chain_hash(prev_hash, body)
                    conn.execute(
                        "INSERT INTO events (seq, body, hash) VALUES (?, ?, ?)",
                        (seq, body.decode("utf-8"), digest),
                    )
                    conn.execute("COMMIT")
                except BaseException:
                    conn.execute("ROLLBACK")
                    raise
        except sqlite3.Error as exc:
            raise AuditError(f"no se pudo escribir el evento: {exc}") from exc
        return AuditEvent.model_validate({**json.loads(body), "hash": digest})

    def events(self) -> Iterator[AuditEvent]:
        with closing(self._connect()) as conn:
            rows = conn.execute("SELECT body, hash FROM events ORDER BY seq").fetchall()
        for body, digest in rows:
            yield AuditEvent.model_validate({**json.loads(body), "hash": digest})

    def head(self) -> Anchor:
        with closing(self._connect()) as conn:
            row = conn.execute("SELECT seq, hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
        return Anchor(seq=row[0], hash=row[1]) if row else Anchor(seq=0, hash=GENESIS_HASH)


def _fail(count: int, head: str, seq: int | None, error: str) -> VerifyResult:
    return VerifyResult(ok=False, count=count, head_hash=head, first_bad_seq=seq, error=error)


def verify_log(path: Path, anchor: Anchor | None = None) -> VerifyResult:
    """Recorre el log y comprueba la cadena entera. No necesita el pepper."""
    if not path.is_file():
        return _fail(0, GENESIS_HASH, None, "el registro no existe")
    try:
        with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True)) as conn:
            rows = conn.execute("SELECT seq, body, hash FROM events ORDER BY seq").fetchall()
    except sqlite3.Error as exc:
        return _fail(0, GENESIS_HASH, None, f"el registro no se puede leer: {exc}")

    prev_hash = GENESIS_HASH
    count = 0
    anchor_seen = anchor is None or anchor.seq == 0
    for seq, body, digest in rows:
        expected_seq = count + 1
        if seq != expected_seq:
            return _fail(count, prev_hash, expected_seq, f"falta el evento {expected_seq}")
        if not isinstance(body, str) or not isinstance(digest, str):
            return _fail(count, prev_hash, seq, "evento con tipos inesperados")
        try:
            parsed = json.loads(body)
            raw = body.encode("utf-8")
            well_formed = (
                isinstance(parsed, dict)
                and parsed.get("seq") == seq
                and parsed.get("prev_hash") == prev_hash
                and rfc8785.dumps(parsed) == raw
            )
        except (ValueError, rfc8785.CanonicalizationError):
            well_formed = False
        if not well_formed:
            return _fail(count, prev_hash, seq, "el cuerpo del evento no encaja en la cadena")
        if not hmac.compare_digest(chain_hash(prev_hash, raw), digest):
            return _fail(count, prev_hash, seq, "el hash del evento no coincide")
        prev_hash = digest
        count += 1
        if anchor is not None and anchor.seq == seq:
            if not hmac.compare_digest(anchor.hash, digest):
                return _fail(count, prev_hash, seq, "el evento anclado ha cambiado")
            anchor_seen = True

    if anchor is not None and anchor.seq == 0 and anchor.hash != GENESIS_HASH:
        return _fail(count, prev_hash, None, "ancla no válida")
    if not anchor_seen:
        assert anchor is not None
        return _fail(
            count,
            prev_hash,
            None,
            f"el log es más corto que el ancla (falta el evento {anchor.seq})",
        )
    return VerifyResult(ok=True, count=count, head_hash=prev_hash)


def anchor_as_git_tag(anchor: Anchor, repo: Path, *, sign: bool = False) -> str:
    """Publica el ancla como etiqueta anotada (o firmada) en un repositorio git.

    La etiqueta solo protege si el repo se sincroniza con un remoto que el atacante
    del log no controla.
    """
    name = f"audit-anchor-{anchor.seq}"
    message = anchor.model_dump_json()
    cmd = ["git", "-C", str(repo), "tag", "-s" if sign else "-a", name, "-m", message]
    try:
        subprocess.run(cmd, check=True, capture_output=True, text=True)  # noqa: S603
    except (OSError, subprocess.CalledProcessError) as exc:
        detail = exc.stderr.strip() if isinstance(exc, subprocess.CalledProcessError) else exc
        raise AuditError(f"no se pudo crear la etiqueta {name}: {detail}") from exc
    return name
