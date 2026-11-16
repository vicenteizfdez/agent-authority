"""CLI `aa`. El estado (claves, pepper, registro) vive en `AA_HOME`, fuera del repo."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any
from uuid import uuid4

import typer
import yaml

from agent_authority.audit.log import (
    Anchor,
    AuditError,
    AuditLog,
    anchor_as_git_tag,
    load_or_create_pepper,
    verify_log,
)
from agent_authority.enforce import Enforcer
from agent_authority.grants.keys import (
    KeyStore,
    aa_home,
    generate_signing_key,
    load_private_key,
    save_key_pair,
)
from agent_authority.grants.tokens import (
    GrantIssuanceError,
    TokenError,
    issue_token,
    verify_token,
)
from agent_authority.models import ActionRequest, Constraint, Grant, Outcome
from agent_authority.policy.model import load_policy
from agent_authority.policy.testing import run_case_file

DEFAULT_ISSUER = "agent-authority-local"

app = typer.Typer(no_args_is_help=True, help="Identidad y autoridad para agentes de IA.")
keys_app = typer.Typer(no_args_is_help=True, help="Claves de firma.")
grant_app = typer.Typer(no_args_is_help=True, help="Grants firmados.")
audit_app = typer.Typer(no_args_is_help=True, help="Registro de auditoría.")
policy_app = typer.Typer(no_args_is_help=True, help="Políticas.")
app.add_typer(keys_app, name="keys")
app.add_typer(grant_app, name="grant")
app.add_typer(audit_app, name="audit")
app.add_typer(policy_app, name="policy")

IssuerOpt = Annotated[str, typer.Option(help="Identificador del servicio que firma.")]
DbOpt = Annotated[Path | None, typer.Option(help="Ruta del registro (por defecto, en AA_HOME).")]


def _keys_dir() -> Path:
    return aa_home() / "keys"


def _audit_db(db: Path | None) -> Path:
    return db if db is not None else aa_home() / "audit.db"


def _fail(message: str) -> typer.Exit:
    typer.echo(f"error: {message}", err=True)
    return typer.Exit(code=1)


def _read_yaml(path: Path) -> Any:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


@keys_app.command("generate")
def keys_generate() -> None:
    """Genera un par de claves Ed25519 en AA_HOME/keys y muestra su kid."""
    kid = save_key_pair(generate_signing_key(), _keys_dir())
    typer.echo(kid)


@grant_app.command("issue")
def grant_issue(
    grant_file: Annotated[Path, typer.Argument(help="YAML con issuer, subject y constraints.")],
    parent: Annotated[
        Path | None, typer.Option(help="Fichero con el token padre, si es una delegación.")
    ] = None,
    issuer: IssuerOpt = DEFAULT_ISSUER,
) -> None:
    """Firma un grant (o un sub-grant de `--parent`) y escribe el token."""
    now = datetime.now(UTC)
    data = _read_yaml(grant_file)
    try:
        chain: list[Grant] = []
        if parent is not None:
            verified = verify_token(
                parent.read_text(encoding="utf-8").strip(),
                KeyStore.from_directory(_keys_dir()),
                issuer=issuer,
                now=now,
            )
            chain = list(verified.chain)
        grant = Grant(
            id=uuid4(),
            issuer=data["issuer"],
            subject=data["subject"],
            delegated_from=chain[-1].id if chain else None,
            constraints=Constraint.model_validate(data["constraints"]),
        )
        token = issue_token([*chain, grant], load_private_key(_keys_dir()), issuer=issuer, now=now)
    except TokenError as exc:
        raise _fail(f"token padre no válido: {exc.message}") from exc
    except (GrantIssuanceError, LookupError, KeyError, ValueError) as exc:
        raise _fail(str(exc)) from exc
    typer.echo(token)


@grant_app.command("show")
def grant_show(token_file: Path, issuer: IssuerOpt = DEFAULT_ISSUER) -> None:
    """Verifica un token y muestra su cadena de grants."""
    try:
        verified = verify_token(
            token_file.read_text(encoding="utf-8").strip(),
            KeyStore.from_directory(_keys_dir()),
            issuer=issuer,
            now=datetime.now(UTC),
        )
    except TokenError as exc:
        raise _fail(f"{exc.code.value}: {exc.message}") from exc
    typer.echo(json.dumps([g.model_dump(mode="json") for g in verified.chain], indent=2))


@app.command("decide")
def decide(
    token_file: Annotated[Path, typer.Option("--token", help="Fichero con el token.")],
    request_file: Annotated[Path, typer.Option("--request", help="YAML de la petición.")],
    policy_file: Annotated[Path, typer.Option("--policy", help="YAML de la política.")],
    db: DbOpt = None,
    issuer: IssuerOpt = DEFAULT_ISSUER,
) -> None:
    """Decide una petición y la audita. Salida: 0 allow, 2 needs_approval, 1 deny."""
    now = datetime.now(UTC)
    try:
        policy = load_policy(policy_file)
        data = dict(_read_yaml(request_file))
        data.setdefault("request_id", str(uuid4()))
        data.setdefault("ts", now.isoformat())
        request = ActionRequest.model_validate(data)
        audit = AuditLog(_audit_db(db), load_or_create_pepper(aa_home()))
    except (AuditError, OSError, ValueError, TypeError) as exc:
        raise _fail(str(exc)) from exc

    enforcer = Enforcer(
        keystore=KeyStore.from_directory(_keys_dir()), policy=policy, audit=audit, issuer=issuer
    )
    decision = enforcer.authorize(token_file.read_text(encoding="utf-8").strip(), request)
    typer.echo(decision.model_dump_json(indent=2))
    codes = {Outcome.ALLOW: 0, Outcome.NEEDS_APPROVAL: 2, Outcome.DENY: 1}
    raise typer.Exit(code=codes[decision.outcome])


@audit_app.command("verify")
def audit_verify(
    db: DbOpt = None,
    anchor: Annotated[
        Path | None, typer.Option(help="Fichero JSON con un ancla previa (seq y hash).")
    ] = None,
) -> None:
    """Comprueba la cadena de hashes entera. Sale con 1 si hay manipulación."""
    pinned = None
    if anchor is not None:
        try:
            pinned = Anchor.model_validate_json(anchor.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise _fail(f"ancla ilegible: {exc}") from exc
    result = verify_log(_audit_db(db), pinned)
    if not result.ok:
        where = f" (evento {result.first_bad_seq})" if result.first_bad_seq else ""
        raise _fail(f"registro manipulado o ilegible{where}: {result.error}")
    typer.echo(f"OK: {result.count} eventos, cabeza {result.head_hash}")


@audit_app.command("anchor")
def audit_anchor(
    db: DbOpt = None,
    out: Annotated[Path | None, typer.Option(help="Guardar el ancla en este fichero.")] = None,
    git_tag: Annotated[
        Path | None, typer.Option(help="Crear una etiqueta git con el ancla en este repo.")
    ] = None,
    sign: Annotated[bool, typer.Option(help="Firmar la etiqueta (git tag -s).")] = False,
) -> None:
    """Emite un ancla del estado actual del log, tras verificarlo."""
    path = _audit_db(db)
    result = verify_log(path)
    if not result.ok:
        raise _fail(f"no se ancla un registro que no verifica: {result.error}")
    current = Anchor(seq=result.count, hash=result.head_hash)
    text = current.model_dump_json()
    if out is not None:
        out.write_text(text + "\n", encoding="utf-8")
    if git_tag is not None:
        try:
            typer.echo(f"etiqueta: {anchor_as_git_tag(current, git_tag, sign=sign)}", err=True)
        except AuditError as exc:
            raise _fail(str(exc)) from exc
    typer.echo(text)


@policy_app.command("test")
def policy_test(cases_file: Path) -> None:
    """Ejecuta un fichero de casos given/when/then contra su política."""
    try:
        results = run_case_file(cases_file)
    except (OSError, ValueError, KeyError) as exc:
        raise _fail(str(exc)) from exc
    for result in results:
        typer.echo(result.describe())
    failed = sum(1 for r in results if not r.passed)
    typer.echo(f"{len(results) - failed}/{len(results)} casos correctos")
    if failed:
        raise typer.Exit(code=1)
