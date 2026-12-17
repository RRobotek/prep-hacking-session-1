#!/usr/bin/env python3
"""DES with a guessable "standardised" key: key = b"IOTDEV" + two digits, only
~100 possibilities. DES isn't broken — the key is. Brute the tiny keyspace.

Kit version — imports from symkit (brute_force_key, strip_pkcs7). Annotated: solution.py.
"""
import sys
import json
import pathlib

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(next(p for p in [HERE, *HERE.parents] if (p / "symkit.py").exists())))
from symkit import *                                              # noqa: E402

desc = (HERE / "desc").read_text()
cfg = json.loads(desc[desc.index("{"):desc.rindex("}") + 1])
namespace = cfg["namespace"].encode()
ct = bytes.fromhex(cfg["message"])

keys = [namespace + f"{a}{b}".encode() for a in range(10) for b in range(10)]
key, pt = brute_force_key(ct, keys, algo="DES", mode="ECB", want=b"cns{")

print(f"key = {key.decode()}")
print(strip_pkcs7(pt, block=8).decode())
