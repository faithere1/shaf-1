"""Cross-check core.canonical.es_number against V8 (Node.js) on random doubles.

Usage: python3 tools/jcs_number_crosscheck.py [N] [SEED]
Requires `node` on PATH. Prints the number of values compared and mismatches.
RFC 8785 Appendix B recommends running V8 as a live reference with random IEEE 754 values.
"""

import pathlib
import random
import struct
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from core.canonical import es_number  # noqa: E402

N = int(sys.argv[1]) if len(sys.argv) > 1 else 200_000
SEED = int(sys.argv[2]) if len(sys.argv) > 2 else 8785
rng = random.Random(SEED)

vals = []
while len(vals) < N:
    mode = len(vals) % 3
    if mode == 0:  # uniform bit patterns (all exponents)
        x = struct.unpack(">d", rng.getrandbits(64).to_bytes(8, "big"))[0]
    elif mode == 1:  # integers and near-integers around 2^53 and 1e21
        x = float(rng.choice([rng.randrange(-2**60, 2**60), rng.randrange(10**20, 10**22)]))
    else:  # decimals near the fixed/exponent boundaries 1e-7 and 1e21
        x = rng.uniform(1, 10) * 10.0 ** rng.choice([-8, -7, -6, -5, 20, 21, 22])
    if x == x and x not in (float("inf"), float("-inf")):
        vals.append(x)

hexes = "\n".join(struct.pack(">d", v).hex() for v in vals)
js = r"""
const lines = require('fs').readFileSync(0, 'utf8').trim().split('\n');
const out = lines.map(h => { const b = Buffer.from(h, 'hex'); return JSON.stringify(b.readDoubleBE(0)); });
process.stdout.write(out.join('\n'));
"""
res = subprocess.run(["node", "-e", js], input=hexes, capture_output=True, text=True, check=True)
v8 = res.stdout.split("\n")
node_ver = subprocess.run(["node", "--version"], capture_output=True, text=True).stdout.strip()
bad = [(v, a, b) for v, a, b in zip(vals, (es_number(v) for v in vals), v8) if a != b]
print(f"node {node_ver}; seed {SEED}; compared {len(vals)}; mismatches {len(bad)}")
for v, a, b in bad[:10]:
    print(f"  {v!r}: core={a} v8={b}")
sys.exit(1 if bad or len(v8) != len(vals) else 0)
