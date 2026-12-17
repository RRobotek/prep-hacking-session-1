#!/usr/bin/env python3
"""Fake "hash" that is really a keyless reversible permutation (output length ==
input length, every step invertible). Run the rounds backwards.

Forward round (rnd 0..7): phase 1 per byte: x^=k; x=rol(x,r); x=(x+a)&0xff
with k=(rnd*23+i*17)&0xff, r=(rnd^i)&7, a=(rnd+1)*(i+3); phase 2 chaining:
s[i]^=rol(s[i-1], i&7). Invert: reverse rounds, undo phase 2 then phase 1.

Kit version — imports rol/ror from symkit. Annotated: solution.py.
"""
import sys
import pathlib

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(next(p for p in [HERE, *HERE.parents] if (p / "symkit.py").exists())))
from symkit import rol, ror                                       # noqa: E402

target = "2647457a3b8ecb1cfedef2ce42958eeaa0016bb097c81b0948913d08e619a42e59f30e"
s = bytearray.fromhex(target)
n = len(s)

for rnd in reversed(range(8)):
    # undo phase 2 (chaining), going backwards so s[i-1] is still final
    for i in range(n - 1, 0, -1):
        s[i] ^= rol(s[i - 1], i & 7)
    # undo phase 1, each step in reverse order: subtract a, ror by r, xor k
    for i in range(n):
        x = (s[i] - ((rnd + 1) * (i + 3))) & 0xff
        x = ror(x, (rnd ^ i) & 7)
        x ^= (rnd * 23 + i * 17) & 0xff
        s[i] = x

print(s.decode())
