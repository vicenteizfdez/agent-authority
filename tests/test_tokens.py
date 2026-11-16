from __future__ import annotations

import base64
import json
from datetime import timedelta
from decimal import Decimal

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from joserfc import jwt
from joserfc.jwk import OctKey, OKPKey

from agent_authority.grants.keys import (
    KeyStore,
    generate_signing_key,
    kid_of,
    load_private_key,
    save_key_pair,
)
from agent_authority.grants.tokens import (
    ALG,
    TOKEN_TYP,
    GrantIssuanceError,
    TokenError,
    _claims_for,
    issue_token,
    verify_token,
)
from agent_authority.models import ReasonCode
from tests.conftest import ISSUER, NOW, child_grant, root_grant


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _code(token: str, keystore: KeyStore, **kw: object) -> ReasonCode:
    with pytest.raises(TokenError) as info:
        verify_token(token, keystore, issuer=str(kw.get("issuer", ISSUER)), now=NOW)
    return info.value.code


# --- Emisión y verificación ----------------------------------------------------------


def test_ida_y_vuelta(signing_key: OKPKey, keystore: KeyStore) -> None:
    parent = root_grant()
    child = child_grant(parent, allowed_actions=("mcp.files.read",), max_amount_per_tx=None)
    token = issue_token([parent, child], signing_key, issuer=ISSUER, now=NOW)
    verified = verify_token(token, keystore, issuer=ISSUER, now=NOW)
    assert verified.chain == (parent, child)
    assert verified.kid == kid_of(signing_key)


def test_claims_siguen_rfc_8693_y_9396(signing_key: OKPKey) -> None:
    parent = root_grant()
    child = child_grant(parent)
    token = issue_token([parent, child], signing_key, issuer=ISSUER, now=NOW)
    decoded = jwt.decode(token, signing_key, algorithms=[ALG])
    claims = decoded.claims
    assert decoded.header["typ"] == TOKEN_TYP
    assert claims["sub"] == "user:laura"
    assert claims["act"] == {"sub": "agent:sub", "act": {"sub": "agent:ap"}}
    assert claims["jti"] == str(child.id)
    assert claims["exp"] == int(child.constraints.not_after.timestamp())
    (detail,) = claims["authorization_details"]
    assert detail["type"] == "agent_authority_grant"
    assert detail["actions"] == ["payments.create", "mcp.files.read"]


def test_token_caducado(signing_key: OKPKey, keystore: KeyStore) -> None:
    token = issue_token([root_grant()], signing_key, issuer=ISSUER, now=NOW)
    for late in (timedelta(minutes=30), timedelta(days=1)):
        with pytest.raises(TokenError) as info:
            verify_token(token, keystore, issuer=ISSUER, now=NOW + late)
        assert info.value.code is ReasonCode.TOKEN_EXPIRED


def test_token_todavia_no_vigente(signing_key: OKPKey, keystore: KeyStore) -> None:
    token = issue_token([root_grant()], signing_key, issuer=ISSUER, now=NOW)
    with pytest.raises(TokenError) as info:
        verify_token(token, keystore, issuer=ISSUER, now=NOW - timedelta(minutes=31))
    assert info.value.code is ReasonCode.TOKEN_NOT_YET_VALID


def test_no_se_firma_una_delegacion_que_amplia(signing_key: OKPKey) -> None:
    parent = root_grant()
    wider = child_grant(parent, max_amount_per_tx=Decimal("501"))
    with pytest.raises(GrantIssuanceError, match="max_amount_per_tx"):
        issue_token([parent, wider], signing_key, issuer=ISSUER, now=NOW)


def test_no_se_firma_vida_larga_ni_grant_caducado(signing_key: OKPKey) -> None:
    long_lived = root_grant(not_after=NOW + timedelta(hours=2))
    with pytest.raises(GrantIssuanceError, match="vigencia"):
        issue_token([long_lived], signing_key, issuer=ISSUER, now=NOW)
    with pytest.raises(GrantIssuanceError, match="caducado"):
        issue_token([root_grant()], signing_key, issuer=ISSUER, now=NOW + timedelta(hours=1))
    with pytest.raises(GrantIssuanceError, match="raíz"):
        issue_token([child_grant(root_grant())], signing_key, issuer=ISSUER, now=NOW)


def test_claves_en_disco(tmp_path_factory: pytest.TempPathFactory) -> None:
    directory = tmp_path_factory.mktemp("keys")
    kid = save_key_pair(generate_signing_key(), directory)
    private = directory / f"{kid}.private.pem"
    assert private.stat().st_mode & 0o777 == 0o600
    assert kid_of(load_private_key(directory)) == kid
    assert KeyStore.from_directory(directory).get(kid) is not None
    save_key_pair(generate_signing_key(), directory)
    with pytest.raises(LookupError):
        load_private_key(directory)  # ambiguo: hay dos
    assert kid_of(load_private_key(directory, kid)) == kid


# --- Ataques conocidos contra JWT ----------------------------------------------------


def test_clave_desconocida(signing_key: OKPKey) -> None:
    token = issue_token([root_grant()], signing_key, issuer=ISSUER, now=NOW)
    assert _code(token, KeyStore()) is ReasonCode.TOKEN_UNKNOWN_KEY
    assert _code(token, KeyStore([generate_signing_key()])) is ReasonCode.TOKEN_UNKNOWN_KEY


def test_firma_de_otra_clave_con_kid_de_confianza(signing_key: OKPKey, keystore: KeyStore) -> None:
    grant = root_grant()
    header = {"alg": ALG, "typ": TOKEN_TYP, "kid": kid_of(signing_key)}
    forged = jwt.encode(
        header, _claims_for([grant], ISSUER, 0), generate_signing_key(), algorithms=[ALG]
    )
    assert _code(forged, keystore) is ReasonCode.TOKEN_INVALID


def test_alg_none(signing_key: OKPKey, keystore: KeyStore) -> None:
    claims = _claims_for([root_grant()], ISSUER, 0)
    header = {"alg": "none", "typ": TOKEN_TYP, "kid": kid_of(signing_key)}
    token = f"{_b64(json.dumps(header).encode())}.{_b64(json.dumps(claims).encode())}."
    assert _code(token, keystore) is ReasonCode.TOKEN_INVALID


def test_confusion_de_algoritmo_hs256_con_la_clave_publica(
    signing_key: OKPKey, keystore: KeyStore
) -> None:
    claims = _claims_for([root_grant()], ISSUER, 0)
    # La librería ya se niega a importar una clave pública PEM como secreto HMAC;
    # el atacante usaría entonces el material público en bruto.
    with pytest.raises(ValueError, match="oct"):
        OctKey.import_key(signing_key.as_pem(private=False))
    secret = OctKey.import_key(str(signing_key.as_dict()["x"]) * 2)
    header = {"alg": "HS256", "typ": TOKEN_TYP, "kid": kid_of(signing_key)}
    token = jwt.encode(header, claims, secret, algorithms=["HS256"])
    assert _code(token, keystore) is ReasonCode.TOKEN_INVALID


def test_tipo_de_token_y_emisor(signing_key: OKPKey, keystore: KeyStore) -> None:
    claims = _claims_for([root_grant()], ISSUER, 0)
    header = {"alg": ALG, "typ": "JWT", "kid": kid_of(signing_key)}
    plain_jwt = jwt.encode(header, claims, signing_key, algorithms=[ALG])
    assert _code(plain_jwt, keystore) is ReasonCode.TOKEN_INVALID
    token = issue_token([root_grant()], signing_key, issuer=ISSUER, now=NOW)
    assert _code(token, keystore, issuer="otro-servicio") is ReasonCode.TOKEN_INVALID


def test_claims_que_no_coinciden_con_la_cadena(signing_key: OKPKey, keystore: KeyStore) -> None:
    """Un firmante defectuoso no puede alargar `exp` más allá del grant."""
    grant = root_grant()
    header = {"alg": ALG, "typ": TOKEN_TYP, "kid": kid_of(signing_key)}
    tweaks: tuple[dict[str, object], ...] = (
        {"exp": int((NOW + timedelta(days=30)).timestamp())},
        {"sub": "user:otra"},
        {"act": {"sub": "agent:otro"}},
        {"authorization_details": []},
        {"extra": 1},
    )
    for tweak in tweaks:
        claims = {**_claims_for([grant], ISSUER, 0), **tweak}
        token = jwt.encode(header, claims, signing_key, algorithms=[ALG])
        assert _code(token, keystore) is ReasonCode.TOKEN_CLAIMS_INCONSISTENT


def test_token_enorme(keystore: KeyStore) -> None:
    assert _code("a" * 20_000, keystore) is ReasonCode.TOKEN_INVALID


# --- Fuzzing del verificador (idea D) -------------------------------------------------


@settings(max_examples=300, deadline=None)
@given(junk=st.text(max_size=200) | st.binary(max_size=200).map(lambda b: b.decode("latin-1")))
def test_fuzz_basura_nunca_verifica(keystore: KeyStore, junk: str) -> None:
    with pytest.raises(TokenError):
        verify_token(junk, keystore, issuer=ISSUER, now=NOW)


@settings(max_examples=300, deadline=None)
@given(data=st.data())
def test_fuzz_cualquier_mutacion_del_token_se_rechaza(
    signing_key: OKPKey, keystore: KeyStore, data: st.DataObject
) -> None:
    """Cambiar un carácter, o cortar el token, nunca produce un token aceptado distinto."""
    token = issue_token([root_grant()], signing_key, issuer=ISSUER, now=NOW)
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_."
    if data.draw(st.booleans()):
        pos = data.draw(st.integers(min_value=0, max_value=len(token) - 1))
        char = data.draw(st.sampled_from(alphabet))
        mutated = token[:pos] + char + token[pos + 1 :]
    else:
        mutated = token[: data.draw(st.integers(min_value=0, max_value=len(token) - 1))]
    if mutated == token:
        return
    try:
        verified = verify_token(mutated, keystore, issuer=ISSUER, now=NOW)
    except TokenError:
        return
    # Único caso admisible: base64url no canónico que decodifica a los mismos bytes.
    original = verify_token(token, keystore, issuer=ISSUER, now=NOW)
    assert verified == original


@settings(max_examples=200, deadline=None)
@given(
    header=st.dictionaries(
        st.sampled_from(["alg", "typ", "kid", "crit", "jwk", "jku", "x5u", "b64"]),
        st.none() | st.booleans() | st.integers() | st.text(max_size=20) | st.lists(st.text()),
        max_size=5,
    ),
    payload=st.dictionaries(
        st.sampled_from(["iss", "sub", "exp", "nbf", "iat", "aa_chain", "act", "jti"]),
        st.none() | st.integers() | st.text(max_size=20) | st.lists(st.integers(), max_size=3),
        max_size=6,
    ),
    signature=st.binary(max_size=80),
)
def test_fuzz_cabeceras_y_claims_arbitrarios(
    keystore: KeyStore, header: dict[str, object], payload: dict[str, object], signature: bytes
) -> None:
    token = ".".join(
        [_b64(json.dumps(header).encode()), _b64(json.dumps(payload).encode()), _b64(signature)]
    )
    with pytest.raises(TokenError):
        verify_token(token, keystore, issuer=ISSUER, now=NOW)
