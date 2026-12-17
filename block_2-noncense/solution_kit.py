#!/usr/bin/env python3
"""AES-CTR nonce reuse again (CTR turns a BLOCK cipher into a STREAM cipher):
same key+nonce -> two-time pad. P_flag = C_known XOR P_known XOR C_flag.

Kit version — imports from symkit (two_time_pad). Annotated: solution.py.
"""
import sys
import pathlib

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(next(p for p in [HERE, *HERE.parents] if (p / "symkit.py").exists())))
from symkit import *                                              # noqa: E402

p_known = (HERE / "known_message.txt").read_bytes().rstrip(b"\n")
c_known = load_hex(HERE / "ciphertext_known.hex")
c_flag = load_hex(HERE / "ciphertext_flag.hex")

print(two_time_pad(c_known, p_known, c_flag).decode())
