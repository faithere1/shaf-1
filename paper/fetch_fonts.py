"""Download the pre-print's fonts into paper/fonts/ (git-ignored) and verify them.

Stdlib only. Newsreader (running text), Hanken Grotesk (title, headings, boxes,
captions, tables, figures), Geist Mono (code) and STIX Two Math (symbol fallback) are
all under the SIL Open Font License 1.1 and are
taken from the google/fonts repository at a pinned commit; every file is checked
against a pinned SHA-256 before it is kept. The PDF embeds font subsets, so the
fonts are needed only to rebuild it (paper/build_paper.py).

    python3 -I paper/fetch_fonts.py
"""

from __future__ import annotations

import hashlib
import pathlib
import ssl
import sys
import urllib.parse
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent
OUT = ROOT / "fonts"
COMMIT = "97b86ff6f36da243cc5de16185f9e82eebec2970"   # google/fonts main, 2026-12-11
BASE = f"https://raw.githubusercontent.com/google/fonts/{COMMIT}/ofl/"

# (path in google/fonts/ofl, local name, SHA-256)
FILES = [
    ("newsreader/Newsreader[opsz,wght].ttf", "Newsreader[opsz,wght].ttf",
     "8a08d13f8a6c0d51be379a60af84f945f65369a67e509ee3c3bdcc421254d7c1"),
    ("newsreader/Newsreader-Italic[opsz,wght].ttf", "Newsreader-Italic[opsz,wght].ttf",
     "796668611f80b64d5adf182fde3b6f29ed83b4e7cbec7b96937e84ac01364792"),
    ("newsreader/OFL.txt", "OFL-Newsreader.txt",
     "fdfad38143ec470553cae82a1e45320bdd1b9ec70415d37bd0171051d8a4ded8"),
    ("hankengrotesk/HankenGrotesk[wght].ttf", "HankenGrotesk[wght].ttf",
     "813b3f8fa0965405669a89b38e51bbefd95eef6b8e20d1cb2d8c10cce062662f"),
    ("hankengrotesk/HankenGrotesk-Italic[wght].ttf", "HankenGrotesk-Italic[wght].ttf",
     "ae5731726ff75301a3cb63f2e98d1babc77d55ab09fb8e229ca75f5bd46fbe32"),
    ("hankengrotesk/OFL.txt", "OFL-HankenGrotesk.txt",
     "e02ccb89a86839b22feff7872ff5cc355cc0f58318d29eee20e2cf83a612f16d"),
    ("geistmono/GeistMono[wght].ttf", "GeistMono[wght].ttf",
     "d00e590b8eb3a59acc329b2d044fd143ae935090b7da33199ebee27cc7de8196"),
    ("geistmono/OFL.txt", "OFL-GeistMono.txt",
     "1781d2806a07d91c4edf4740b88449fab7d0eadad53f7c351b94cd4d4eb8c00f"),
    ("stixtwomath/STIXTwoMath-Regular.ttf", "STIXTwoMath-Regular.ttf",
     "562551b15b836e6e01d1b7350909baf3c8c8d83260c1190fbf4544333e6936de"),
    ("stixtwomath/OFL.txt", "OFL-STIXTwoMath.txt",
     "0c8825913b60d858aacdb33c4ca6660a7d64b0d6464702efbb19313f5765861a"),
]

__all__ = ["FILES", "fetch", "missing", "main"]


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def missing() -> list[str]:
    """Local names that are absent or do not match their pinned hash."""
    bad = []
    for _, name, digest in FILES:
        p = OUT / name
        if not p.exists() or _sha(p.read_bytes()) != digest:
            bad.append(name)
    return bad


def _context() -> ssl.SSLContext:
    """Verified TLS; python.org builds on macOS may lack a CA bundle, so fall back
    to the system bundle. Verification is never switched off."""
    ctx = ssl.create_default_context()
    if not ctx.get_ca_certs() and pathlib.Path("/etc/ssl/cert.pem").exists():
        ctx = ssl.create_default_context(cafile="/etc/ssl/cert.pem")
    return ctx


def fetch() -> list[str]:
    OUT.mkdir(exist_ok=True)
    done = []
    for src, name, digest in FILES:
        p = OUT / name
        if p.exists() and _sha(p.read_bytes()) == digest:
            continue
        url = BASE + urllib.parse.quote(src, safe="/")
        with urllib.request.urlopen(url, timeout=60, context=_context()) as r:
            data = r.read()
        got = _sha(data)
        if got != digest:
            raise SystemExit(f"SHA-256 mismatch for {src}: {got} != {digest}")
        p.write_bytes(data)
        done.append(name)
    return done


def main(argv: list[str]) -> int:
    if "--check" in argv:
        bad = missing()
        print("fonts ok" if not bad else "missing or wrong: " + ", ".join(bad))
        return 1 if bad else 0
    done = fetch()
    print(f"fetched {len(done)}, verified {len(FILES)} files in {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
