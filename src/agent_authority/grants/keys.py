"""Claves de firma Ed25519. Viven fuera del repo, en `AA_HOME`.

No se implementa criptografía aquí: generación, serialización y huella son de
`joserfc` y `cryptography`. El `kid` es la huella RFC 7638 de la clave pública,
calculada siempre a partir de la clave y nunca leída de un nombre de fichero.
"""

from __future__ import annotations

import os
from pathlib import Path

from joserfc.jwk import OKPKey

_PRIVATE_SUFFIX = ".private.pem"
_PUBLIC_SUFFIX = ".public.pem"


def aa_home() -> Path:
    """Directorio de estado local (claves, pepper, base de auditoría)."""
    env = os.environ.get("AA_HOME")
    return Path(env) if env else Path.home() / ".local" / "share" / "agent-authority"


def generate_signing_key() -> OKPKey:
    return OKPKey.generate_key("Ed25519", private=True)


def kid_of(key: OKPKey) -> str:
    return key.thumbprint()


def _write_private(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)


def save_key_pair(key: OKPKey, directory: Path) -> str:
    """Guarda la clave privada (0600) y la pública. Devuelve el `kid`."""
    if not key.is_private:
        raise ValueError("se necesita una clave privada")
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    kid = kid_of(key)
    _write_private(directory / f"{kid}{_PRIVATE_SUFFIX}", key.as_pem(private=True))
    (directory / f"{kid}{_PUBLIC_SUFFIX}").write_bytes(key.as_pem(private=False))
    return kid


def load_private_key(directory: Path, kid: str | None = None) -> OKPKey:
    """Carga la clave privada indicada, o la única que haya si no se indica `kid`."""
    candidates = sorted(directory.glob(f"*{_PRIVATE_SUFFIX}")) if directory.is_dir() else []
    keys = [OKPKey.import_key(p.read_bytes()) for p in candidates]
    if kid is not None:
        keys = [k for k in keys if kid_of(k) == kid]
    if len(keys) != 1:
        raise LookupError(f"se esperaba una clave privada y hay {len(keys)} en {directory}")
    return keys[0]


class KeyStore:
    """Claves públicas de confianza, indexadas por `kid`."""

    def __init__(self, keys: list[OKPKey] | None = None) -> None:
        self._keys: dict[str, OKPKey] = {}
        for key in keys or []:
            self.add(key)

    def add(self, key: OKPKey) -> str:
        public = OKPKey.import_key(key.as_pem(private=False))
        if public.curve_name != "Ed25519":
            raise ValueError("solo se admiten claves Ed25519")
        kid = kid_of(public)
        self._keys[kid] = public
        return kid

    def get(self, kid: str) -> OKPKey | None:
        return self._keys.get(kid)

    def __len__(self) -> int:
        return len(self._keys)

    @classmethod
    def from_directory(cls, directory: Path) -> KeyStore:
        store = cls()
        if directory.is_dir():
            for path in sorted(directory.glob(f"*{_PUBLIC_SUFFIX}")):
                store.add(OKPKey.import_key(path.read_bytes()))
        return store
