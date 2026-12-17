#!/usr/bin/env python3
"""Another fake "hash" (reversible permutation), three phases per round:
phase 1 per byte: s[i]^=(rnd*41+i*17)&0xff; s[i]=rol(s[i],(rnd+i)&7)
phase 2 chaining: s[i]^=s[i-1]
phase 3 whole-array rotate LEFT by 1.
Invert each round in reverse phase order: 3 (rotate right), 2 (backwards), 1.

Kit version — imports rol/ror from symkit. Annotated: solution.py.
"""
import sys
import pathlib

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(next(p for p in [HERE, *HERE.parents] if (p / "symkit.py").exists())))
from symkit import rol, ror                                       # noqa: E402

digest = "5f070b54361613bca31a123e95321cff154ba64f549bb34fdc7688f10efb569aed4ccbd6ba"
state = bytearray.fromhex(digest)
n = len(state)

for rnd in reversed(range(8)):
    # phase 3^-1: undo whole-array left rotation -> rotate right by 1
    state = state[-1:] + state[:-1]
    # phase 2^-1: undo chaining, backwards
    for i in range(n - 1, 0, -1):
        state[i] ^= state[i - 1]
    # phase 1^-1: ror then xor the per-byte constant
    for i in range(n):
        state[i] = ror(state[i], (rnd + i) & 7)
        state[i] ^= (rnd * 41 + i * 17) & 0xff

print(state.decode())
