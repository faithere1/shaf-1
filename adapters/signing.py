"""Key generation and signing for the adapters (spec §9.8, §11.3, §12).

The sentry only verifies (core/oob.py). Signing happens in two places that are
not the sentry: the operator who signs configuration files, and the approver
console (adapters/cli_approver.py). Both use this module.

Profiles: ML-DSA-65 (liboqs-python) is preferred, Ed25519 (cryptography) is the
compatibility profile. UNSAFE_TEST_HMAC is not offered here. Keys come from the
libraries' own generators (CSPRNG); no fixed key exists in this module.

`oqs` is imported only after core.oob has confirmed that liboqs is already on
disk (core.oob never lets liboqs-python start its automatic build).
"""

from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass, field
from typing import Any

from core.canonical import config_signing_input, sha3
from core.oob import ED25519, ML_DSA_65, SECURE_PROFILES, SignatureVerifier, StartupError

__all__ = ["KeyPair", "available_profiles", "preferred_profile", "generate", "sign",
           "sign_config", "write_private", "read_private", "b64", "fingerprint"]


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


@dataclass(frozen=True)
class KeyPair:
    kid: str
    alg: str
    public_key: bytes
    secret_key: bytes = field(repr=False)


def available_profiles() -> tuple[str, ...]:
    """Secure profiles usable on this machine, in preference order."""
    return tuple(p for p in SignatureVerifier().available() if p in SECURE_PROFILES)


def preferred_profile() -> str:
    avail = available_profiles()
    if not avail:
        raise StartupError("no signing profile: install liboqs-python (ML-DSA-65) "
                           "or cryptography (Ed25519), see requirements-dev.txt")
    return avail[0]


def _oqs() -> Any:
    if ML_DSA_65 not in available_profiles():
        raise StartupError("ML-DSA-65 not available")
    import oqs  # safe: core.oob imported it successfully during detection

    return oqs


def generate(kid: str, alg: str | None = None) -> KeyPair:
    alg = alg or preferred_profile()
    if alg == ML_DSA_65:
        oqs = _oqs()
        with oqs.Signature(ML_DSA_65) as s:
            pk = bytes(s.generate_keypair())
            sk = bytes(s.export_secret_key())
        return KeyPair(kid, alg, pk, sk)
    if alg == ED25519:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        priv = Ed25519PrivateKey.generate()
        return KeyPair(kid, alg, priv.public_key().public_bytes_raw(), priv.private_bytes_raw())
    raise StartupError(f"unsupported signing profile {alg!r}")


def sign(kp: KeyPair, message: bytes) -> bytes:
    if kp.alg == ML_DSA_65:
        oqs = _oqs()
        with oqs.Signature(ML_DSA_65, kp.secret_key) as s:
            return bytes(s.sign(message))
    if kp.alg == ED25519:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        return Ed25519PrivateKey.from_private_bytes(kp.secret_key).sign(message)
    raise StartupError(f"unsupported signing profile {kp.alg!r}")


def sign_config(kp: KeyPair, tag_name: str, file_bytes: bytes) -> bytes:
    """A §9.8 signature file (routes.sig, opening_book.sig, approvers.sig)."""
    sig = sign(kp, config_signing_input(tag_name, file_bytes))
    doc = {"ver": 1, "alg": kp.alg, "kid": kp.kid, "sig": b64(sig)}
    return (json.dumps(doc, indent=2) + "\n").encode("ascii")


def write_private(path: str, kp: KeyPair, **extra: str) -> None:
    """Write a private key file with mode 0600. Refuses to overwrite."""
    doc = {"kid": kp.kid, "alg": kp.alg, "public_key": b64(kp.public_key),
           "secret_key": b64(kp.secret_key), **extra}
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as f:
        json.dump(doc, f, indent=2)
        f.write("\n")


def read_private(path: str) -> tuple[KeyPair, dict[str, Any]]:
    st = os.stat(path)
    if st.st_mode & 0o077:
        raise StartupError(f"{path}: private key file must not be readable by group/others")
    with open(path, encoding="ascii") as f:
        doc = json.load(f)
    kp = KeyPair(doc["kid"], doc["alg"], base64.b64decode(doc["public_key"], validate=True),
                 base64.b64decode(doc["secret_key"], validate=True))
    if kp.alg not in SECURE_PROFILES:
        raise StartupError(f"{path}: profile {kp.alg!r} is not allowed for signing")
    return kp, doc


def fingerprint(public_key: bytes) -> str:
    """Short SHA3-256 fingerprint of a public key, for display only."""
    return sha3(public_key).hex()[:16]
