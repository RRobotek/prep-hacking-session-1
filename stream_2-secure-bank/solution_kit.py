#!/usr/bin/env python3
"""Salsa20 used correctly for confidentiality (fresh nonce per message) but with
NO integrity. A stream cipher is malleable: C' = C XOR (P XOR P'), so knowing a
transaction's plaintext lets us rewrite it (same length) and the server, having
no MAC, accepts the forgery.

Kit version — imports from symkit (forge). Annotated: solution.py.
NOTE: the live server needs the UA-VPN; the menu/prompts below are assumptions.
The cryptographic core (forge) is exact and key-free.
"""
import sys
import json
import socket
import pathlib

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(next(p for p in [HERE, *HERE.parents] if (p / "symkit.py").exists())))
from symkit import forge                                          # noqa: E402

HOST, PORT, NONCE_LEN = "cns-test.idlab.uantwerpen.be", 50001, 8   # Salsa20 nonce = 8 bytes


def tx(frm, to, amount):
    """The server's exact plaintext encoding (no spaces)."""
    return json.dumps({"from": frm, "to": to, "amount": amount}, separators=(",", ":")).encode()


def recv_until(sock, marker, timeout=5):
    sock.settimeout(timeout)
    buf = b""
    while marker not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    return buf


def main():
    with socket.create_connection((HOST, PORT)) as s:
        recv_until(s, b">")
        s.sendall(b"transfer\n"); recv_until(s, b"to:")
        s.sendall(b"user2\n"); recv_until(s, b"amount:")
        s.sendall(b"000001\n")                                    # a legit tiny transfer
        blob = bytes.fromhex(recv_until(s, b"\n").strip().split()[-1].decode())

        known = tx("user1", "user2", "000001")                    # what the blob decrypts to
        desired = tx("admin", "user2", "999999")                  # same lengths (5->5, 6->6)
        forged = forge(blob, known, desired, nonce_len=NONCE_LEN)

        s.sendall(b"submit " + forged.hex().encode() + b"\n")
        print(recv_until(s, b"cns{").decode(errors="replace"))
        print(s.recv(4096).decode(errors="replace"))


if __name__ == "__main__":
    main()
