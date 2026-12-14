"""SHAF-1 v0.1 signature profiles, configuration keyring and approver registry
(spec §9.8, §11.4 step 2, §12, §13.3).

Profiles (§12), in order of preference:
  1. `ML-DSA-65` through `oqs` (liboqs-python), if importable;
  2. `Ed25519` through `cryptography`, if importable;
  3. `UNSAFE_TEST_HMAC` (HMAC-SHA3-256), only in TEST mode.

This is the one module of core/ that may use a non-stdlib package, and only
`oqs` / `cryptography`, imported lazily inside `_load_backends`. Nothing here implements a hash or signature primitive:
the backends are the libraries above and `hmac` + `hashlib.sha3_256`.

No I/O: callers pass file bytes. Raw keys never appear in exceptions or reprs.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping

from core.canonical import TIERS, ShafError, is_component, parse_ijson, utf8
from core.routes import ConfigVerifier, verify_config

__all__ = ["ML_DSA_65", "ED25519", "UNSAFE_TEST_HMAC", "PROFILES", "SECURE_PROFILES",
           "StartupError", "SignatureVerifier", "Keyring", "Approver", "ApproverRegistry",
           "parse_approvers", "load_approvers", "test_hmac_sign", "E_APPROVERS_INVALID"]

ML_DSA_65 = "ML-DSA-65"
ED25519 = "Ed25519"
UNSAFE_TEST_HMAC = "UNSAFE_TEST_HMAC"
PROFILES = (ML_DSA_65, ED25519, UNSAFE_TEST_HMAC)   # preference order
SECURE_PROFILES = (ML_DSA_65, ED25519)

# Public-key sizes in bytes: FIPS 204 Table 2 (ML-DSA-65), RFC 8032 §5.1.5 (Ed25519).
_KEY_LEN = {ML_DSA_65: 1952, ED25519: 32}
_MIN_TEST_KEY_LEN = 16

# Spec gap: §13.2 has no code for a signed but invalid approvers.json.
# Provisional log code, mirrors E_BOOK_INVALID / E_ROUTES_INVALID.
E_APPROVERS_INVALID = "E_APPROVERS_INVALID"

# backend(public_key, message, signature) -> bool; must not raise on a bad signature.
Backend = Callable[[bytes, bytes, bytes], bool]


class StartupError(RuntimeError):
    """The engine refuses to start (§12: UNSAFE_TEST_HMAC or no secure verifier in ENFORCE)."""


# ---------------------------------------------------------------------------
# Backends
# ---------------------------------------------------------------------------

def test_hmac_sign(key: bytes, message: bytes) -> bytes:
    """UNSAFE_TEST_HMAC: HMAC-SHA3-256 over the signing input. Tests only."""
    return hmac.new(bytes(key), bytes(message), hashlib.sha3_256).digest()


def _verify_test_hmac(key: bytes, message: bytes, sig: bytes) -> bool:
    return hmac.compare_digest(test_hmac_sign(key, message), bytes(sig))


def _liboqs_present() -> bool:
    """True if the liboqs shared library is already on disk where liboqs-python looks.

    liboqs-python downloads and builds liboqs (git + cmake) at import time when
    it cannot find it. The sentry must never do that, so `oqs` is imported only
    if the library is found first (same search order as liboqs-python 0.16).
    """
    import ctypes.util
    import os
    import pathlib

    if ctypes.util.find_library("oqs") or ctypes.util.find_library("liboqs"):
        return True
    base = pathlib.Path(os.environ.get("OQS_INSTALL_PATH") or pathlib.Path.home() / "_oqs")
    names = ("liboqs.dylib", "liboqs.so", "oqs.dll", "liboqs.dll")
    return any((base / d / n).is_file() for d in ("lib", "lib64", "bin") for n in names)


def _load_backends() -> dict[str, Backend]:
    """Detect the optional libraries. Missing or broken ones are simply absent."""
    found: dict[str, Backend] = {}
    try:
        if not _liboqs_present():
            raise ImportError("liboqs shared library not found; not importing oqs")
        import oqs  # liboqs-python, optional

        if ML_DSA_65 in oqs.get_enabled_sig_mechanisms():
            def _mldsa(pk: bytes, msg: bytes, sig: bytes) -> bool:
                with oqs.Signature(ML_DSA_65) as v:
                    return v.verify(msg, sig, pk) is True
            found[ML_DSA_65] = _mldsa
    except (Exception, SystemExit):  # ImportError, a build without ML-DSA, failed load
        pass
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        def _ed25519(pk: bytes, msg: bytes, sig: bytes) -> bool:
            try:
                Ed25519PublicKey.from_public_bytes(pk).verify(sig, msg)
                return True
            except InvalidSignature:
                return False
        found[ED25519] = _ed25519
    except Exception:
        pass
    return found


_DETECTED: dict[str, Backend] | None = None


def _detected() -> dict[str, Backend]:
    global _DETECTED
    if _DETECTED is None:
        _DETECTED = _load_backends()
    return _DETECTED


class SignatureVerifier:
    """Verifies one signature with one profile.

    `allow_unsafe_test` enables UNSAFE_TEST_HMAC (TEST mode only). `backends`
    replaces library detection (used by tests to exercise the selection
    logic; real deployments leave it None).
    """

    __slots__ = ("_backends", "allow_unsafe_test")

    def __init__(self, *, allow_unsafe_test: bool = False,
                 backends: Mapping[str, Backend] | None = None) -> None:
        if not isinstance(allow_unsafe_test, bool):
            raise ValueError("allow_unsafe_test")
        table = dict(_detected() if backends is None else backends)
        if not set(table) <= set(SECURE_PROFILES):
            raise ValueError("backends may only provide ML-DSA-65 / Ed25519")
        if allow_unsafe_test:
            table[UNSAFE_TEST_HMAC] = _verify_test_hmac
        self._backends = table
        self.allow_unsafe_test = allow_unsafe_test

    def available(self) -> tuple[str, ...]:
        """Usable profiles, in preference order."""
        return tuple(p for p in PROFILES if p in self._backends)

    def secure(self) -> bool:
        return any(p in self._backends for p in SECURE_PROFILES)

    def preferred(self) -> str:
        """ML-DSA-65 -> Ed25519 -> UNSAFE_TEST_HMAC (TEST only); else StartupError."""
        avail = self.available()
        if not avail:
            raise StartupError("no signature profile available")
        return avail[0]

    def verify(self, alg: str, key: bytes, message: bytes, sig: bytes) -> bool:
        """True only if `alg` is usable here and the signature verifies. Never raises."""
        try:
            fn = self._backends.get(alg) if isinstance(alg, str) else None
            if fn is None:
                return False
            return fn(bytes(key), bytes(message), bytes(sig)) is True
        except Exception:
            return False

    def __repr__(self) -> str:
        return f"SignatureVerifier(available={self.available()!r})"


# ---------------------------------------------------------------------------
# Configuration keyring (§9.8 trust anchors)
# ---------------------------------------------------------------------------

def _check_key(alg: str, key: Any) -> bytes:
    if alg not in PROFILES:
        raise ValueError("unknown profile")
    if not isinstance(key, (bytes, bytearray)):
        raise ValueError("key must be bytes")
    key = bytes(key)
    if alg == UNSAFE_TEST_HMAC:
        if len(key) < _MIN_TEST_KEY_LEN:
            raise ValueError("test key too short")
    elif len(key) != _KEY_LEN[alg]:
        raise ValueError("public key length")
    return key


class Keyring:
    """Configuration-signing trust anchors: kid -> (pinned alg, public key).

    An instance is a `core.routes.ConfigVerifier`: it returns True only if
    `kid` is known, `alg` equals the algorithm pinned for `kid` and the
    signature verifies (§9.8).
    """

    __slots__ = ("_keys", "_verifier")

    def __init__(self, keys: Mapping[str, tuple[str, bytes]], verifier: SignatureVerifier) -> None:
        if not isinstance(verifier, SignatureVerifier):
            raise ValueError("verifier")
        table: dict[str, tuple[str, bytes]] = {}
        for kid, (alg, key) in dict(keys).items():
            if not isinstance(kid, str) or not kid:
                raise ValueError("kid")
            utf8(kid)
            if alg == UNSAFE_TEST_HMAC and not verifier.allow_unsafe_test:
                raise StartupError("UNSAFE_TEST_HMAC configuration key outside TEST mode")
            table[kid] = (alg, _check_key(alg, key))
        self._keys = table
        self._verifier = verifier

    @property
    def unsafe(self) -> bool:
        return any(alg == UNSAFE_TEST_HMAC for alg, _ in self._keys.values())

    def kids(self) -> frozenset[str]:
        return frozenset(self._keys)

    def has_key(self, key: bytes) -> bool:
        return any(hmac.compare_digest(k, key) for _, k in self._keys.values())

    def __call__(self, signing_input: bytes, alg: str, kid: str, sig: bytes) -> bool:
        pinned = self._keys.get(kid) if isinstance(kid, str) else None
        if pinned is None or alg != pinned[0]:   # alg pinned per kid, never taken alone
            return False
        return self._verifier.verify(pinned[0], pinned[1], signing_input, sig)

    def __repr__(self) -> str:
        return f"Keyring(kids={sorted(self._keys)!r})"


# ---------------------------------------------------------------------------
# Approver registry (§11.4)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Approver:
    kid: str
    approver: str
    alg: str
    public_key: bytes = field(repr=False)
    allowed_tiers: frozenset[str]
    allowed_zones: frozenset[str]


class ApproverRegistry:
    """A verified approvers.json. `get(kid)` gives the pinned entry or None."""

    __slots__ = ("_by_kid",)

    def __init__(self, approvers: Iterable[Approver]) -> None:
        by_kid: dict[str, Approver] = {}
        for a in approvers:
            if not isinstance(a, Approver) or a.kid in by_kid:
                raise ShafError(E_APPROVERS_INVALID, "duplicate kid")
            by_kid[a.kid] = a
        self._by_kid = by_kid

    def get(self, kid: Any) -> Approver | None:
        return self._by_kid.get(kid) if isinstance(kid, str) else None

    @property
    def unsafe(self) -> bool:
        return any(a.alg == UNSAFE_TEST_HMAC for a in self._by_kid.values())

    def kids(self) -> tuple[str, ...]:
        return tuple(self._by_kid)

    def __len__(self) -> int:
        return len(self._by_kid)


_REG_TOP = frozenset({"version", "approvers"})
_REG_ENTRY = frozenset({"kid", "approver", "alg", "public_key", "allowed_tiers",
                        "allowed_zones"})


def _invalid(detail: str) -> ShafError:
    return ShafError(E_APPROVERS_INVALID, detail)


def _text(v: Any, what: str) -> str:
    if not isinstance(v, str) or not v or len(utf8(v)) > 255:
        raise _invalid(what)
    return v


def _str_set(v: Any, allowed: Callable[[str], bool], what: str) -> frozenset[str]:
    if not isinstance(v, list) or not v or not all(isinstance(x, str) and allowed(x) for x in v):
        raise _invalid(what)
    if len(set(v)) != len(v):
        raise _invalid(what + " duplicate")
    return frozenset(v)


def parse_approvers(file_bytes: bytes, verifier: SignatureVerifier,
                    config_keys: Keyring | None = None) -> ApproverRegistry:
    """§11.4 registry content. The whole file or nothing (§13.3)."""
    try:
        doc = parse_ijson(file_bytes)
    except ShafError:
        raise _invalid("not I-JSON") from None
    if not isinstance(doc, dict) or set(doc) != _REG_TOP:
        raise _invalid("top-level members")
    if not isinstance(doc["version"], float) or doc["version"] != 1.0:
        raise _invalid("version")
    raw = doc["approvers"]
    if not isinstance(raw, list):
        raise _invalid("approvers")
    out: list[Approver] = []
    kids: set[str] = set()
    for e in raw:
        if not isinstance(e, dict) or set(e) != _REG_ENTRY:
            raise _invalid("entry members")
        kid = _text(e["kid"], "kid")
        if kid in kids:
            raise _invalid("duplicate kid")
        kids.add(kid)
        approver = _text(e["approver"], "approver")
        alg = e["alg"]
        if alg not in PROFILES:
            raise _invalid("alg")
        if alg == UNSAFE_TEST_HMAC and not verifier.allow_unsafe_test:
            raise StartupError("UNSAFE_TEST_HMAC approver key outside TEST mode")
        if not isinstance(e["public_key"], str):
            raise _invalid("public_key")
        try:
            key = base64.b64decode(e["public_key"].encode("ascii"), validate=True)
            _check_key(alg, key)
        except (ValueError, UnicodeError, binascii.Error):
            raise _invalid("public_key") from None
        if config_keys is not None and (kid in config_keys.kids() or config_keys.has_key(key)):
            raise _invalid("approver key equals a configuration key (§9.8)")
        out.append(Approver(kid, approver, alg, key,
                            _str_set(e["allowed_tiers"], lambda x: x in TIERS, "allowed_tiers"),
                            _str_set(e["allowed_zones"], is_component, "allowed_zones")))
    return ApproverRegistry(out)


def load_approvers(file_bytes: bytes, sig_file: bytes | None, config_keys: ConfigVerifier | None,
                   verifier: SignatureVerifier) -> ApproverRegistry:
    """Verify approvers.sig (§9.8, tag APPROVERSSIG), then parse. Raises ShafError.

    A registry that does not verify is not loaded: then no token is accepted (§11.4).
    """
    verify_config("APPROVERSSIG", file_bytes, sig_file, config_keys)
    return parse_approvers(file_bytes, verifier,
                           config_keys if isinstance(config_keys, Keyring) else None)
