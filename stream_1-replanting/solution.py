# Challenge: "replanting" -- stream cipher over a Linear Congruential Generator
#
# WHAT IS GIVEN
#   cipher.py  : an LCG-based stream cipher (XOR with an LCG keystream)
#   public.txt : a known plaintext ("STATUS: SERVER ONLINE") and its ciphertext
#   secret.txt : the secret ciphertext (holds the flag), 41 bytes
#
# THE CIPHER
#   state = (A*state + C) mod 2**31           # LCG, 31-bit state
#   keystream_byte = (state >> 16) & 0xff     # emit bits 16..23 of each state
#   ciphertext = plaintext XOR keystream
#
# TWO STACKED WEAKNESSES
#   (1) SEED REUSE: the known capture and the secret were encrypted with the
#       SAME seed -> SAME keystream. XOR the known pair to get keystream:
#           KS = P_known XOR C_known            (first 21 bytes)
#       That already decrypts the first 21 bytes of the secret.
#
#   (2) AN LCG IS NOT A CRYPTO PRNG: the secret is longer (41 bytes) than the
#       known keystream (21 bytes). A real stream cipher would leave us stuck,
#       but an LCG is fully predictable once its internal state is known. So we
#       RECOVER THE STATE and roll it forward to make more keystream.
#
# RECOVERING THE STATE
#   Each output byte reveals only bits 16..23 of a 31-bit state. Unknown bits:
#   0..15 (16 bits) + 24..30 (7 bits) = 23 bits. Brute-force those 2**23
#   candidates for the first state; the true one is the one that reproduces
#   ALL 21 known keystream bytes when rolled forward.
#
#   Two gotchas:
#     - All bits matter: A*state mod 2**31 mixes every bit via carries, so we
#       must recover the full 31-bit state, not just the high bits.
#     - Emit order: generate_keystream() advances THEN emits, so the recovered
#       state emits its byte first, before the next advance. Always verify the
#       regenerated keystream against the known bytes.
#
# TAKEAWAY
#   Never build a stream cipher on a non-cryptographic PRNG (LCG, Mersenne
#   Twister, rand()). A handful of outputs reveals the state and all future
#   output. And, again: don't reuse the seed/key.

A = 1103515245
C = 12345
M = 2 ** 31

def advance(state):
    return (A * state + C) % M

# --- Step 1: keystream from the known (plaintext, ciphertext) pair ---
p_known = b"STATUS: SERVER ONLINE"
c_known = bytes.fromhex("22135cc0b9daa9e717f98a998e6ee5e92655e1a88f")
ks = [p ^ c for p, c in zip(p_known, c_known)]

# --- Step 2: brute-force the LCG state that produced those 21 bytes ---
# Known: bits 16..23 of the first state == ks[0]. Unknown: bits 0..15, 24..30.
hi = ks[0] << 16
state1 = None
for low in range(1 << 16):
    for high in range(1 << 7):
        cand = (high << 24) | hi | low
        st, ok = cand, True
        for j in range(1, len(ks)):          # roll forward, check the rest
            st = advance(st)
            if (st >> 16) & 0xff != ks[j]:
                ok = False
                break
        if ok:
            state1 = cand
            break
    if state1 is not None:
        break

assert state1 is not None, "state not found"

# --- Step 3: regenerate enough keystream and decrypt the secret ---
secret = bytes.fromhex(open("secret.txt").read().strip())
st = state1
keystream = []
for _ in range(len(secret)):
    keystream.append((st >> 16) & 0xff)      # emit first, THEN advance
    st = advance(st)

assert keystream[:len(ks)] == ks, "keystream mismatch -- check emit order"

flag = bytes(s ^ k for s, k in zip(secret, keystream))
print(flag.decode())
