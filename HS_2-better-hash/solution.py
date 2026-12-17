# Challenge: "better-hash" -- inverting a fake hash function
#
# WHAT IS GIVEN
#   The source of bettererhash(msg) and its output (hex) for the flag.
#
# WHY IT'S BREAKABLE
#   A real hash is one-way: it compresses input to a fixed size (losing
#   information) and uses operations that can't be undone. This one does
#   neither:
#     - output length == input length (35 bytes in, 35 bytes out)
#     - every operation is invertible
#   So it's a keyless reversible permutation, not a hash. We just run every
#   step backwards, in reverse order.
#
# THE FORWARD STEPS (per round rnd = 0..7)
#   Phase 1, for each byte i:
#       x ^= k            k = (rnd*23 + i*17) & 0xff
#       x = rol(x, r)     r = (rnd ^ i) & 7
#       x = (x + a)&0xff  a = (rnd+1)*(i+3)
#   Phase 2, chaining, for i = 1..len-1:
#       s[i] ^= rol(s[i-1], i & 7)
#
# HOW TO INVERT
#   - Rounds go in reverse: rnd = 7..0.
#   - Within a round, undo phase 2 first (it ran last), then phase 1.
#   - Phase 2: s[i-1] used in the forward pass was already its FINAL value.
#     Loop i BACKWARDS (len-1 down to 1) so s[i-1] is still final when we
#     use it, and XOR the same thing back in (XOR undoes itself).
#   - Phase 1, in reverse order:
#       subtract a (mod 256)  ->  rotate right by r  ->  XOR with k
#     rol is a rotation (bits wrap around, nothing lost), so ror undoes it.
#   All constants depend only on rnd and i, never on secrets, so we can
#   recompute them.
#
# TAKEAWAY
#   Many rounds of reversible steps are still reversible. Don't roll your
#   own crypto.

def rol(x, n):
    return ((x << n) | (x >> (8 - n))) & 0xff

def ror(x, n):
    return ((x >> n) | (x << (8 - n))) & 0xff

target = "2647457a3b8ecb1cfedef2ce42958eeaa0016bb097c81b0948913d08e619a42e59f30e"
s = bytearray.fromhex(target)

for rnd in reversed(range(8)):

    # Undo phase 2 (chaining), going backwards
    for i in range(len(s) - 1, 0, -1):
        s[i] ^= rol(s[i - 1], i & 7)

    # Undo phase 1, each step in reverse order
    for i in range(len(s)):
        x = s[i]
        x = (x - ((rnd + 1) * (i + 3))) & 0xff
        x = ror(x, (rnd ^ i) & 7)
        x ^= (rnd * 23 + i * 17) & 0xff
        s[i] = x

print(s.decode())
