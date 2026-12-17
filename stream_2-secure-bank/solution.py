#!/usr/bin/env python3
# Challenge: "secure-bank" -- stream-cipher MALLEABILITY (bit flipping)
#
# WHY THE USUAL ATTACK DOES NOT WORK HERE
#   Unlike the earlier challenges, this cipher is used correctly for
#   CONFIDENTIALITY:
#     - Salsa20 is a real, secure stream cipher (not an LCG).
#     - A fresh random 8-byte nonce is generated per message, so there is NO
#       keystream reuse -> the two-time-pad attack does NOT apply.
#   We cannot read the key and cannot recover plaintext from ciphertext alone.
#
# THE REAL BUG: NO INTEGRITY (the ciphertext is malleable)
#   A stream cipher is just:  ciphertext = plaintext XOR keystream.
#   Flip a bit in the ciphertext and you flip the SAME bit in the decrypted
#   plaintext -- no key needed. The keystream depends only on (key, nonce),
#   and the nonce is sent along unchanged, so tampering doesn't disturb it.
#   There is no MAC / authentication tag, so the server never notices.
#
#   Normally you'd be blind (you don't know what your flips produce), but the
#   JSON format is PUBLIC and fixed-width:
#       {"from":"user1","to":"user2","amount":"xxxxxx"}
#     (json.dumps(..., separators=(",",":")) -> no spaces)
#   Knowing plaintext P at a position lets us rewrite it to anything P':
#       C  = P  XOR KS
#       C' = P' XOR KS
#       => C' = C XOR (P XOR P')          # the keystream KS cancels out
#   So we XOR the ciphertext with (P XOR P') on exactly the bytes we change.
#
# THE ONE CONSTRAINT: SAME LENGTH
#   A stream cipher is byte-aligned; ciphertext length == plaintext length.
#   Making a field longer/shorter shifts everything after it out of sync with
#   the keystream -> garbage. So substitutions must be the SAME length:
#       "user1" -> "user2"   OK (5 == 5)
#       "000001" -> "999999" OK (6 == 6)
#       "user1" -> "bob"     NO (length changes)
#   The bank's rigid fixed-width format actually makes this easier for us.
#
# THE ATTACK (as if connected over the UA-VPN)
#   1. Get the server to give us ONE blob (nonce+ciphertext) whose plaintext
#      we fully know -- a transfer it legitimately lets us make.
#   2. Reconstruct that exact plaintext P, byte for byte.
#   3. Choose the forged plaintext P' (same length) the server would refuse to
#      issue directly -- e.g. draining another account, or a bigger amount.
#   4. Send nonce + (ciphertext XOR (P XOR P')). It decrypts to P', passes
#      (there is no integrity check), and the transfer executes.
#
# TAKEAWAY
#   Encryption != authentication. A stream cipher gives confidentiality but
#   zero integrity. Always use authenticated encryption (ChaCha20-Poly1305,
#   AES-GCM) or encrypt-then-MAC so tampering is detected.

import socket
import json

HOST = "cns-test.idlab.uantwerpen.be"
PORT = 50001

NONCE_LEN = 8  # Salsa20 nonce size (see the hint: secrets.token_bytes(8))


# --- the cryptographic core: this is the whole exploit ----------------------
def forge(blob: bytes, known_pt: bytes, desired_pt: bytes) -> bytes:
    """Rewrite an encrypted transaction without the key.

    blob        = nonce (8 bytes) || ciphertext
    known_pt    = the plaintext we KNOW this blob decrypts to
    desired_pt  = what we want it to decrypt to (MUST be the same length)

    Returns a new blob (same nonce) that decrypts to desired_pt.
    """
    nonce, ct = blob[:NONCE_LEN], blob[NONCE_LEN:]
    if not (len(known_pt) == len(desired_pt) == len(ct)):
        raise ValueError(
            f"length mismatch: ct={len(ct)} known={len(known_pt)} "
            f"desired={len(desired_pt)} -- substitutions must preserve length"
        )
    # C' = C XOR (P XOR P'); unchanged bytes XOR 0 = themselves.
    new_ct = bytes(c ^ p ^ q for c, p, q in zip(ct, known_pt, desired_pt))
    return nonce + new_ct


def transaction_bytes(frm: str, to: str, amount: str) -> bytes:
    """Reproduce the server's exact plaintext encoding (no spaces)."""
    return json.dumps(
        {"from": frm, "to": to, "amount": amount},
        separators=(",", ":"),
    ).encode()


# --- server interaction -----------------------------------------------------
# NOTE: the exact menu/prompts are assumptions -- I could not see the live
# server. Adjust recv/send and the field values to match what it actually does.
def recv_until(sock, marker: bytes, timeout=5) -> bytes:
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
        recv_until(s, b">")  # banner / menu prompt (assumption)

        # 1) Ask the server for a transaction we are ALLOWED to make, and
        #    capture the nonce+ciphertext it returns. Here: a tiny transfer
        #    from our own account. (Menu navigation is server-specific.)
        s.sendall(b"transfer\n")
        recv_until(s, b"to:")
        s.sendall(b"user2\n")        # Bob
        recv_until(s, b"amount:")
        s.sendall(b"000001\n")       # a legit, tiny amount
        resp = recv_until(s, b"\n")

        # The server returns nonce||ciphertext (hex, per the challenge).
        blob = bytes.fromhex(resp.strip().split()[-1].decode())

        # 2) The plaintext we KNOW this blob holds (server fixes "from" to us):
        known = transaction_bytes(frm="user1", to="user2", amount="000001")

        # 3) The forged plaintext -- same length, something it would refuse:
        #    drain the bank's account to pay Bob a large (6-digit) sum.
        desired = transaction_bytes(frm="admin", to="user2", amount="999999")
        #    ^ "user1"->"admin" is 5->5 OK; "000001"->"999999" is 6->6 OK.
        #    If a replacement changes length, forge() will refuse -- pick a
        #    same-length value (pad numbers with leading zeros, etc.).

        # 4) Forge and submit.
        forged = forge(blob, known, desired)
        s.sendall(b"submit " + forged.hex().encode() + b"\n")

        print(recv_until(s, b"cns{").decode(errors="replace"))
        print(s.recv(4096).decode(errors="replace"))  # the flag


if __name__ == "__main__":
    main()
