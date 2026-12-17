#!/usr/bin/env python3
"""RTSP HTTP Digest auth (RFC 2069, MD5): the password is never sent, but the
captured handshake lets us guess offline. response = MD5(HA1:nonce:HA2) with
HA1=MD5(user:realm:pw), HA2=MD5(method:uri) — only the password is unknown.

Kit version — imports from symkit (crack_digest). Annotated: solution.py.
Values below were lifted from the captured Digest handshake in the pcap
(RTSP on non-standard port 50002: tshark -d tcp.port==50002,rtsp).
"""
import sys
import pathlib

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(next(p for p in [HERE, *HERE.parents] if (p / "symkit.py").exists())))
from symkit import *                                              # noqa: E402

username = "user"
realm = "PythonRTSP"
nonce = "4874a055c3f4390506d99e6c51a9e3e360cbef8a62abd7079e11faddcb70a38c"
method = "DESCRIBE"
uri = "rtsp://cns-test.idlab.uantwerpen.be:50002/video"
target = "b3539154c5b784bba2c47a1a6c7c4ab0"               # the client's captured response

pw = crack_digest(target, username, realm, nonce, method, uri, str(HERE / "rockyou.txt"))
print("password:", pw if pw else "(not found)")
