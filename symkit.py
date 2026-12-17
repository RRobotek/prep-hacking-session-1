"""
symkit — one-stop toolkit for SYMMETRIC-crypto CTF challenges.

Companion to cryptokit.py (public-key / number theory, session 2) and netkit.py
(network protocols, session 3). symkit covers the hacking-session-1 material:
stream ciphers, block ciphers, hashes, and the ways people misuse them.

    from symkit import *

Sections
    1. basics        xor, load_hex, rol/ror, strip_pkcs7, b2i/i2b, hexdump,
                     looks_like_text, find_flag
    2. keystream     recover_keystream, two_time_pad, crib_drag        (nonce/key reuse)
    3. malleability  bitflip, forge                                    (no-integrity tampering)
    4. weak PRNG     lcg_next, lcg_crack, lcg_keystream                (LCG stream cipher)
    5. block ciphers ecb_encrypt/decrypt, brute_force_key,
                     meet_in_middle, strip_pkcs7                       (DES/AES, MITM, ECB)
    6. digest auth   md5, http_digest, crack_digest                   (HTTP/RTSP Digest)

Hash-inversion challenges are bespoke, so symkit just gives you the rol/ror
primitives and you run the rounds backwards (see hash_* / HS_2 solution_kit.py).

Block-cipher helpers need pycryptodome (in requirements.txt); everything else is
pure Python / hashlib.
"""

import hashlib

try:
    from Crypto.Cipher import AES, DES
    _HAVE_CRYPTO = True
except ImportError:
    _HAVE_CRYPTO = False


# ======================================================================
# 1. BASICS
# ======================================================================

def xor(a, b):
    """XOR two byte strings, truncating to the shorter (zip semantics).

    This is the workhorse: keystream = xor(ciphertext, plaintext), and
    decrypt = xor(ciphertext, keystream). Accepts bytes, bytearray or list[int].
    """
    if isinstance(a, str):
        a = a.encode()
    if isinstance(b, str):
        b = b.encode()
    return bytes(x ^ y for x, y in zip(a, b))


def load_hex(path):
    """Read a file of hex (any whitespace/newlines allowed) -> bytes."""
    with open(path) as f:
        return bytes.fromhex("".join(f.read().split()))


def rol(x, n, bits=8):
    """Rotate-left an integer within `bits` bits (default a byte)."""
    n %= bits
    mask = (1 << bits) - 1
    return ((x << n) | (x >> (bits - n))) & mask


def ror(x, n, bits=8):
    """Rotate-right an integer within `bits` bits. ror undoes rol."""
    n %= bits
    mask = (1 << bits) - 1
    return ((x >> n) | (x << (bits - n))) & mask


def strip_pkcs7(data, block=8):
    """Remove PKCS#7 padding if it looks valid, else return data unchanged."""
    if not data:
        return data
    pad = data[-1]
    if 1 <= pad <= block and data[-pad:] == bytes([pad]) * pad:
        return data[:-pad]
    return data


def b2i(b):
    if isinstance(b, str):
        b = b.encode()
    return int.from_bytes(b, "big")


def i2b(n, length=None):
    n = int(n)
    if length is None:
        length = max(1, (n.bit_length() + 7) // 8)
    return n.to_bytes(length, "big")


def looks_like_text(b, min_ratio=0.9):
    """True if mostly printable ASCII — sanity-check a decrypt."""
    if isinstance(b, int):
        b = i2b(b)
    if isinstance(b, str):
        b = b.encode()
    if not b:
        return False
    ok = sum(32 <= c < 127 or c in (9, 10, 13) for c in b)
    return ok / len(b) >= min_ratio


def find_flag(data, prefixes=("cns{", "ctf{", "flag{", "CNS{")):
    """Return the first flag-looking substring (cns{...} / ctf{...}) or None."""
    if isinstance(data, bytes):
        data = data.decode("latin1")
    import re
    for p in prefixes:
        m = re.search(re.escape(p) + r"[^}]*\}", data)
        if m:
            return m.group(0)
    return None


def hexdump(data, width=16):
    """Classic offset / hex / ascii dump."""
    if isinstance(data, str):
        data = data.encode()
    for off in range(0, len(data), width):
        chunk = data[off:off + width]
        hexs = " ".join(f"{c:02x}" for c in chunk)
        text = "".join(chr(c) if 32 <= c < 127 else "." for c in chunk)
        print(f"{off:08x}  {hexs:<{width*3}}  {text}")


# ======================================================================
# 2. KEYSTREAM REUSE  (two-time pad: same key+nonce used twice)
# ======================================================================

def recover_keystream(ciphertext, known_plaintext):
    """keystream = C XOR P. One known plaintext reveals the keystream for its length."""
    return xor(ciphertext, known_plaintext)


def two_time_pad(c_known, p_known, c_target):
    """Same keystream reused: P_target = C_known XOR P_known XOR C_target.

    Works for any XOR stream cipher used twice: AES-CTR / RC4 / Salsa20 / an LCG
    cipher with a reused key or nonce. Truncates to the shortest input.
    """
    return xor(recover_keystream(c_known, p_known), c_target)


def crib_drag(c1, c2, crib):
    """Slide a guessed word (crib) along C1 XOR C2 and show what pops out.

    If you know a word appears in ONE of two same-keystream messages, XORing it
    against C1^C2 at the right offset reveals the OTHER message's text there.
    Returns a list of (offset, decoded) where the result looks like text.
    """
    if isinstance(crib, str):
        crib = crib.encode()
    x = xor(c1, c2)
    hits = []
    for off in range(0, len(x) - len(crib) + 1):
        out = bytes(a ^ b for a, b in zip(x[off:off + len(crib)], crib))
        if looks_like_text(out, 0.85):
            hits.append((off, out.decode("latin1")))
    return hits


# ======================================================================
# 3. MALLEABILITY  (encryption without integrity -> controlled tampering)
# ======================================================================

def bitflip(ciphertext, offset, have_plaintext, want_plaintext):
    """Turn known plaintext at `offset` into want_plaintext, no key needed.

    For a stream cipher C = P XOR KS, C'[offset:] = C[offset:] XOR (have XOR want).
    """
    ct = bytearray(ciphertext)
    for i, d in enumerate(xor(have_plaintext, want_plaintext)):
        ct[offset + i] ^= d
    return bytes(ct)


def forge(blob, known_pt, desired_pt, nonce_len=0):
    """Rewrite an encrypted message to decrypt to desired_pt (same length).

    blob = [nonce (nonce_len bytes)] || ciphertext. Returns nonce || new_ct.
    Requires len(known_pt) == len(desired_pt) == len(ciphertext): a stream
    cipher is byte-aligned, so a length change desyncs the keystream.
    """
    nonce, ct = blob[:nonce_len], blob[nonce_len:]
    if not (len(known_pt) == len(desired_pt) == len(ct)):
        raise ValueError(f"length mismatch ct={len(ct)} known={len(known_pt)} "
                         f"desired={len(desired_pt)} — substitutions must preserve length")
    return bytes(nonce) + bytes(c ^ p ^ q for c, p, q in zip(ct, known_pt, desired_pt))


# ======================================================================
# 4. WEAK PRNG  (an LCG makes a predictable "stream cipher")
# ======================================================================

def lcg_next(state, A, C, M):
    """One LCG step: state -> (A*state + C) mod M."""
    return (A * state + C) % M


def lcg_crack(ks, A, C, M, shift=16, state_bits=31):
    """Recover the LCG state that emitted keystream bytes `ks`.

    Cipher model: each output byte = (state >> shift) & 0xff, taken AFTER the
    state is produced (emit order matches cipher.py). ks[0] fixes 8 bits of the
    state; brute-force the remaining state_bits-8 bits and keep the candidate
    that reproduces every ks byte when rolled forward. Returns that first state.
    """
    ks = list(ks)
    hi = ks[0] << shift
    low_bits = shift                         # bits below the emitted byte
    high_bits = state_bits - shift - 8       # bits above it
    for low in range(1 << low_bits):
        for high in range(1 << high_bits):
            cand = (high << (shift + 8)) | hi | low
            st, ok = cand, True
            for j in range(1, len(ks)):
                st = lcg_next(st, A, C, M)
                if (st >> shift) & 0xff != ks[j]:
                    ok = False
                    break
            if ok:
                return cand
    return None


def lcg_keystream(state, n, A, C, M, shift=16):
    """Generate n keystream bytes from a known LCG state (emit first, then step)."""
    out = bytearray()
    st = state
    for _ in range(n):
        out.append((st >> shift) & 0xff)
        st = lcg_next(st, A, C, M)
    return bytes(out)


# ======================================================================
# 5. BLOCK CIPHERS  (DES/AES, ECB, key brute force, meet-in-the-middle)
# ======================================================================

def _mod(algo):
    if not _HAVE_CRYPTO:
        raise RuntimeError("pip install pycryptodome for block-cipher helpers")
    return {"AES": AES, "DES": DES}[algo.upper()]


def ecb_encrypt(key, pt, algo="AES"):
    m = _mod(algo)
    return m.new(key, m.MODE_ECB).encrypt(pt)


def ecb_decrypt(key, ct, algo="AES"):
    m = _mod(algo)
    return m.new(key, m.MODE_ECB).decrypt(ct)


def brute_force_key(ct, keys, algo="AES", mode="ECB", want=b"cns{"):
    """Try each key; return (key, plaintext) for the first decrypt containing `want`.

    `keys` is any iterable of key bytes. Great for predictable/standardised keys
    (e.g. b"IOTDEV"+two digits) or a small keyspace (DES 56-bit is brute-able).
    """
    m = _mod(algo)
    mode_const = {"ECB": m.MODE_ECB}[mode.upper()]
    for key in keys:
        pt = m.new(key, mode_const).decrypt(ct)
        if want in pt:
            return key, pt
    return None, None


def meet_in_middle(P, C, krange, keyfn, algo="AES"):
    """Break double encryption C = E_K2(E_K1(P)) with one known (P, C) pair.

    krange : iterable of the small key space (e.g. range(2**20)).
    keyfn  : maps a small key index -> the full cipher key bytes.
    Returns (k1, k2) indices, or None. Cost ~2*len(krange), not len(krange)**2.
    """
    m = _mod(algo)
    table = {m.new(keyfn(k2), m.MODE_ECB).decrypt(C): k2 for k2 in krange}
    for k1 in krange:
        mid = m.new(keyfn(k1), m.MODE_ECB).encrypt(P)
        if mid in table:
            return k1, table[mid]
    return None


# ======================================================================
# 6. DIGEST AUTH  (HTTP / RTSP Digest, RFC 2069 — offline dictionary attack)
# ======================================================================

def md5(s):
    return hashlib.md5(s.encode() if isinstance(s, str) else s).hexdigest()


def http_digest(username, realm, password, nonce, method, uri):
    """Reproduce the client's Digest `response` (simple no-qop / RFC 2069)."""
    ha1 = md5(f"{username}:{realm}:{password}")
    ha2 = md5(f"{method}:{uri}")
    return md5(f"{ha1}:{nonce}:{ha2}")


def crack_digest(target_response, username, realm, nonce, method, uri, wordlist):
    """Offline dictionary attack on a captured Digest handshake -> password.

    wordlist: path to a file (e.g. rockyou.txt) OR an iterable of strings.
    """
    ha2 = md5(f"{method}:{uri}")                      # password-independent

    def ok(pw):
        return md5(f"{md5(f'{username}:{realm}:{pw}')}:{nonce}:{ha2}") == target_response

    if isinstance(wordlist, str):
        with open(wordlist, "rb") as f:
            for raw in f:
                try:
                    pw = raw.rstrip(b"\n").decode()
                except UnicodeDecodeError:
                    continue
                if ok(pw):
                    return pw
    else:
        for pw in wordlist:
            if ok(pw):
                return pw
    return None


# ======================================================================
# 7. TIMING ATTACK  (server compares a secret byte-by-byte, early-exit)
# ======================================================================

def timing_recover(probe, length, alphabet=None, rounds=7):
    """Recover a secret one byte at a time by timing a comparison that bails early.

    probe(candidate_bytes) -> a float response time (you time the request).
    A correct prefix makes the server compare one byte further, so it is slower.
    Keeps the byte with the max median time, extends, repeats. (Same idea as the
    "Timely Database Updates" challenge.)
    """
    import statistics
    if alphabet is None:
        alphabet = bytes(range(256))
    secret = b""
    for _ in range(length):
        best_b, best_t = None, -1.0
        for b in alphabet:
            t = statistics.median(probe(secret + bytes([b])) for _ in range(rounds))
            if t > best_t:
                best_t, best_b = t, b
        secret += bytes([best_b])
    return secret


__all__ = [k for k in dir() if not k.startswith("_") and k not in ("hashlib", "AES", "DES")]
