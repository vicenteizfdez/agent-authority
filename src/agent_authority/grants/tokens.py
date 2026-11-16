"""Grants como JWT firmados con Ed25519.

El token lleva la cadena de delegación completa (raíz → hoja), firmada por el servicio
de grants.

Claims:
- `iss`: el servicio que firma. `sub`: el principal que delegó en origen.
- `act` (RFC 8693 §4.1): actor actual y, anidados, los anteriores.
- `authorization_details` (RFC 9396): lo que permite el grant hoja.
- `jti`, `nbf`, `exp`: id y vigencia del grant hoja.
- `aa_chain`: los grants completos. Es la fuente de verdad; los demás claims se
  recalculan a partir de ella al verificar y deben coincidir.

El verificador no confía en nada del token antes de comprobar la firma, salvo la
cabecera, que solo usa para elegir la clave pública entre las de confianza.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from joserfc import jws, jwt
from joserfc.jwk import OKPKey
from pydantic import ValidationError

from agent_authority.grants.keys import KeyStore, kid_of
from agent_authority.models import Grant, ReasonCode, delegation_violations

ALG = "Ed25519"  # EdDSA sobre Ed25519; identificador de RFC 9864 ("EdDSA" está en desuso)
TOKEN_TYP = "aa-grant+jwt"  # noqa: S105 - tipo de token, no un secreto
RAR_TYPE = "agent_authority_grant"
MAX_TOKEN_BYTES = 16 * 1024
DEFAULT_MAX_TTL = timedelta(hours=1)
MAX_CHAIN_DEPTH = 4


class GrantIssuanceError(ValueError):
    """La cadena no se puede firmar (amplía al padre, vida demasiado larga...)."""


class TokenError(Exception):
    """El token no es aceptable. `code` es el motivo estable."""

    def __init__(self, code: ReasonCode, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class VerifiedToken:
    chain: tuple[Grant, ...]
    kid: str

    @property
    def leaf(self) -> Grant:
        return self.chain[-1]


def _act_claim(chain: Sequence[Grant]) -> dict[str, Any]:
    act: dict[str, Any] | None = None
    for grant in chain:  # la raíz queda más adentro; la hoja, fuera
        act = {"sub": grant.subject} if act is None else {"sub": grant.subject, "act": act}
    assert act is not None
    return act


def _authorization_details(leaf: Grant) -> list[dict[str, Any]]:
    c = leaf.constraints.model_dump(mode="json")
    return [
        {
            "type": RAR_TYPE,
            "identifier": str(leaf.id),
            "actions": c["allowed_actions"],
            "counterparties": c["allowed_counterparties"],
            "currency": c["currency"],
            "max_amount_per_tx": c["max_amount_per_tx"],
            "daily_budget": c["daily_budget"],
            "require_approval_over": c["require_approval_over"],
            "max_uses": c["max_uses"],
        }
    ]


def _claims_for(chain: Sequence[Grant], issuer: str, iat: int) -> dict[str, Any]:
    leaf = chain[-1]
    return {
        "iss": issuer,
        "sub": chain[0].issuer,
        "act": _act_claim(chain),
        "jti": str(leaf.id),
        "iat": iat,
        "nbf": int(leaf.constraints.not_before.timestamp()),
        "exp": int(leaf.constraints.not_after.timestamp()),
        "authorization_details": _authorization_details(leaf),
        "aa_chain": [g.model_dump(mode="json") for g in chain],
    }


def issue_token(
    chain: Sequence[Grant],
    key: OKPKey,
    *,
    issuer: str,
    now: datetime,
    max_ttl: timedelta = DEFAULT_MAX_TTL,
) -> str:
    """Firma la cadena raíz → hoja. Se niega si algún eslabón amplía al anterior."""
    if now.tzinfo is None:
        raise GrantIssuanceError("now debe llevar zona horaria")
    if not chain:
        raise GrantIssuanceError("la cadena está vacía")
    if len(chain) > MAX_CHAIN_DEPTH:
        raise GrantIssuanceError(f"cadena de {len(chain)} grants > máximo {MAX_CHAIN_DEPTH}")
    if chain[0].delegated_from is not None:
        raise GrantIssuanceError("el primer grant de la cadena no es raíz")
    if len({g.id for g in chain}) != len(chain):
        raise GrantIssuanceError("hay grants repetidos en la cadena")
    for parent, child in zip(chain, chain[1:], strict=False):
        problems = delegation_violations(parent, child)
        if problems:
            raise GrantIssuanceError(f"el grant {child.id} no es válido: " + "; ".join(problems))

    window = chain[-1].constraints
    if window.not_after - window.not_before > max_ttl:
        raise GrantIssuanceError(f"la vigencia supera el máximo permitido ({max_ttl})")
    if window.not_after <= now:
        raise GrantIssuanceError("el grant ya ha caducado")

    header = {"alg": ALG, "typ": TOKEN_TYP, "kid": kid_of(key)}
    claims = _claims_for(chain, issuer, int(now.timestamp()))
    return jwt.encode(header, claims, key, algorithms=[ALG])


def _invalid(message: str) -> TokenError:
    return TokenError(ReasonCode.TOKEN_INVALID, message)


def _int_claim(claims: dict[str, Any], name: str) -> int:
    value = claims.get(name)
    if not isinstance(value, int) or isinstance(value, bool):
        raise _invalid(f"falta el claim {name} o no es un entero")
    return value


def _verify(token: str, keystore: KeyStore, issuer: str, now: datetime) -> VerifiedToken:
    if not isinstance(token, str) or not token or len(token.encode()) > MAX_TOKEN_BYTES:
        raise _invalid("token ausente o demasiado grande")

    header = jws.extract_compact(token.encode()).headers()
    if header.get("alg") != ALG:
        raise _invalid("algoritmo de firma no admitido")
    if header.get("typ") != TOKEN_TYP:
        raise _invalid("tipo de token no admitido")
    kid = header.get("kid")
    key = keystore.get(kid) if isinstance(kid, str) else None
    if key is None or not isinstance(kid, str):
        raise TokenError(ReasonCode.TOKEN_UNKNOWN_KEY, "la clave de firma no es de confianza")

    claims = jwt.decode(token, key, algorithms=[ALG]).claims  # comprueba la firma

    if claims.get("iss") != issuer:
        raise _invalid("emisor inesperado")
    nbf, exp, iat = (_int_claim(claims, name) for name in ("nbf", "exp", "iat"))
    current = now.timestamp()
    if current < nbf:
        raise TokenError(ReasonCode.TOKEN_NOT_YET_VALID, "el token todavía no está vigente")
    if current >= exp:
        raise TokenError(ReasonCode.TOKEN_EXPIRED, "el token ha caducado")

    raw_chain = claims.get("aa_chain")
    if not isinstance(raw_chain, list) or not 1 <= len(raw_chain) <= MAX_CHAIN_DEPTH:
        raise _invalid("cadena de grants ausente o demasiado larga")
    chain = tuple(Grant.model_validate(g) for g in raw_chain)

    expected = json.loads(json.dumps(_claims_for(chain, issuer, iat)))
    if claims != expected:
        raise TokenError(
            ReasonCode.TOKEN_CLAIMS_INCONSISTENT,
            "los claims del token no coinciden con la cadena de grants",
        )
    return VerifiedToken(chain=chain, kid=kid)


def verify_token(token: str, keystore: KeyStore, *, issuer: str, now: datetime) -> VerifiedToken:
    """Verifica firma, tipo, emisor, vigencia y coherencia interna.

    Solo lanza `TokenError`. Cualquier otro fallo se convierte en `TOKEN_INVALID`:
    ante la duda, el token no vale.
    """
    if now.tzinfo is None:
        raise _invalid("now debe llevar zona horaria")
    try:
        return _verify(token, keystore, issuer, now)
    except TokenError:
        raise
    except ValidationError as exc:
        raise _invalid("la cadena de grants no es válida") from exc
    except Exception as exc:  # fallo en cerrado: cualquier error inesperado invalida el token
        raise _invalid(f"token no verificable ({type(exc).__name__})") from exc
