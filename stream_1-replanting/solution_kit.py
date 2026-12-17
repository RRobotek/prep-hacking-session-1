#!/usr/bin/env python3
"""LCG stream cipher: (1) the seed was reused -> keystream from the known pair;
(2) an LCG is predictable, so recover its state from ~21 output bytes and roll
it forward to decrypt the longer secret.

Kit version — imports from symkit (recover_keystream, lcg_crack, lcg_keystream, xor).
Annotated: solution.py.
"""
import sys
import pathlib

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(next(p for p in [HERE, *HERE.parents] if (p / "symkit.py").exists())))
from symkit import *                                              # noqa: E402

A, C, M = 1103515245, 12345, 2 ** 31

p_known = b"STATUS: SERVER ONLINE"
c_known = bytes.fromhex("22135cc0b9daa9e717f98a998e6ee5e92655e1a88f")

ks = recover_keystream(c_known, p_known)                 # first 21 keystream bytes
state = lcg_crack(ks, A, C, M, shift=16, state_bits=31)  # brute the 23 unknown bits
assert state is not None, "LCG state not found"

secret = load_hex(HERE / "secret.txt")
keystream = lcg_keystream(state, len(secret), A, C, M, shift=16)
assert keystream[:len(ks)] == bytes(ks), "emit-order mismatch"

print(xor(secret, keystream).decode())
