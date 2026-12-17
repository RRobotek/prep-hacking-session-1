#!/usr/bin/env python3
"""AES-CTR nonce reuse: same key+nonce -> same keystream -> two-time pad.
P_flag = C_known XOR P_known XOR C_flag, no AES key needed.

Kit version — imports from symkit (two_time_pad). Annotated: solution.py.
"""
import sys
import pathlib

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(next(p for p in [HERE, *HERE.parents] if (p / "symkit.py").exists())))
from symkit import *                                              # noqa: E402

p1 = (HERE / "known_message.txt").read_bytes()
c1 = load_hex(HERE / "ciphertext_known.hex")
c2 = load_hex(HERE / "ciphertext_flag.hex")

print(two_time_pad(c1, p1, c2).decode())
