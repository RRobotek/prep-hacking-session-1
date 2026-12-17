# CNS Hacking Session 1 — symmetric crypto

Capture-the-flag exercises on the *fundamentals* of Computer Networking &
Security (University of Antwerp): stream ciphers, block ciphers, cipher modes,
hashes, and the ways they get misused. Each challenge has an annotated
`solution.py` and a `solution_kit.py` that imports the shared toolkit.

## Layout

```
cheatsheet.tex / cheatsheet.pdf   triage -> attack -> code, + a plain-English deep dive
symkit.py                         the toolkit: import a function, solve a challenge
requirements.txt                  pip deps (pycryptodome, scapy, ...)

HS_1-noncensical/        AES-CTR nonce reuse -> two-time pad
HS_2-better-hash/        invert a homemade "hash" (reversible permutation)
HS_3-corpo-crypto-cult/  RC4 (Office '97) keystream reuse + known plaintext
stream_1-replanting/     LCG stream cipher — recover state, roll forward
stream_2-secure-bank/    Salsa20 with no MAC — malleability / bit-flip forgery (needs UA-VPN)
block_1-key-standard/    DES with a guessable "standardised" key
block_2-noncense/        AES-CTR nonce reuse (CTR = a stream cipher)
block_3-aes-demo/        double AES, 20-bit keys -> meet-in-the-middle (+ ECB BMP crib)
hash_2-better-hash/      invert another homemade "hash"
hash_4-security-cam/     RTSP HTTP Digest auth — offline dictionary attack
```

## Setup

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# hash_4 needs rockyou.txt (git-ignored — 133 MB, over GitHub's limit):
#   https://github.com/brannondorsey/naive-hashcat/releases/download/data/rockyou.txt
# drop it in hash_4-security-cam/rockyou.txt
```

## Running

```bash
python3 HS_1-noncensical/solution_kit.py      # or solution.py for the annotated version
python3 block_3-aes-demo/solution_kit.py      # meet-in-the-middle (~seconds)
python3 hash_4-security-cam/solution_kit.py   # needs rockyou.txt
# ... one solution_kit.py per folder
```

Each `solution_kit.py` finds `symkit.py` at the repo root automatically, so run
them from anywhere. `stream_2-secure-bank` talks to a live server (UA-VPN); its
cryptographic core (`forge`) is exact and key-free, the socket part is a stub.

## symkit — the toolkit

`from symkit import *` and reach for one function:

| Area | Functions |
|---|---|
| basics | `xor`, `load_hex`, `rol`, `ror`, `strip_pkcs7`, `find_flag`, `hexdump` |
| keystream reuse | `recover_keystream`, `two_time_pad`, `crib_drag` |
| malleability | `bitflip`, `forge` |
| weak PRNG | `lcg_next`, `lcg_crack`, `lcg_keystream` |
| block ciphers | `ecb_encrypt`, `ecb_decrypt`, `brute_force_key`, `meet_in_middle` |
| digest auth | `md5`, `http_digest`, `crack_digest` |
| timing | `timing_recover` |

Companion kits: `cryptokit.py` (RSA/ElGamal/DSA/DH — session 2) and `netkit.py`
(SSH/TLS/WPA2/PGP — session 3).

## The lesson in one line

The algorithm is almost never the weak point here — the *use* is: a reused
nonce, a guessable key, a homemade hash that forgets to lose information,
encryption with no integrity, a password in `rockyou.txt`. The `cheatsheet.pdf`
walks each one from the symptom you see down to why it works.
