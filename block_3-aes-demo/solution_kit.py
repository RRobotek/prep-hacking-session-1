#!/usr/bin/env python3
"""Double AES with 20-bit keys ("2x20 = 40 bits, unhackable!") broken by
MEET-IN-THE-MIDDLE: E_K1(P) = D_K2(C), so ~2^21 work instead of 2^40.
Known plaintext comes from the ECB-encrypted BMP: the 32bpp bitfield masks at
offset 54 are fixed, giving a (P, C) pair.

Kit version — imports from symkit (meet_in_middle, ecb_decrypt). Annotated: solution.py.
"""
import sys
import pathlib

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(next(p for p in [HERE, *HERE.parents] if (p / "symkit.py").exists())))
from symkit import *                                              # noqa: E402

data = (HERE / "enc.bmp").read_bytes()
promo = bytes.fromhex(
    "df7c7dfbd5e1ba2af108d658132d5f20d34de27da16375ceabd7a79cbfe7382440"
    "27a4a0b26ec498a2c223a545b9567c20bf423bb38514e6cd6f043ab9e23a84ffa6"
    "745294c224068e1cffd9e8c9e294"
)

P = bytes.fromhex("0000ff0000ff0000ff000000000000ff")  # standard 32bpp BMP masks
C = data[54:70]                                         # encryption starts at offset 54


def keyfn(small):                                       # 20-bit index -> 16-byte AES key
    return small.to_bytes(3, "big") + b"\x00" * 13


k1, k2 = meet_in_middle(P, C, range(2 ** 20), keyfn, algo="AES")
print(f"k1={k1}  k2={k2}")

# C = E_K2(E_K1(P))  =>  P = D_K1(D_K2(C))
pt = ecb_decrypt(keyfn(k1), ecb_decrypt(keyfn(k2), promo))
print(pt.rstrip(b"\n").decode())
