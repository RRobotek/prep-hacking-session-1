# Challenge: "hash_2-better-hash" -- inverting another fake hash
#
# WHY IT'S BREAKABLE
#   A real hash is one-way: it compresses (loses information) and uses
#   operations that can't be undone. This one does neither -- output length ==
#   input length and every step is invertible -- so it's a keyless reversible
#   permutation. We run every step backwards.
#
# THE FORWARD ROUND (rnd = 0..7), three phases:
#   Phase 1, per byte i:
#       state[i] ^= (rnd*41 + i*17) & 0xff        # XOR constant k
#       state[i]  = rol(state[i], (rnd + i) & 7)  # rotate left by r
#   Phase 2, chaining, for i = 1..len-1:
#       state[i] ^= state[i-1]
#   Phase 3, whole-array rotate LEFT by 1:
#       state = state[1:] + state[:1]
#
# INVERTING  ( (f.g.h)^-1 = h^-1 . g^-1 . f^-1 )
#   - Rounds run in reverse: rnd = 7..0.
#   - Within a round undo phases in reverse order: 3, then 2, then 1.
#       Phase 3^-1: rotate RIGHT by 1  ->  state = state[-1:] + state[:-1]
#                   (do this FIRST so index i lines up for phases 2 and 1)
#       Phase 2^-1: loop i BACKWARDS (len-1..1), state[i] ^= state[i-1]
#                   (so state[i-1] is still its final value when used)
#       Phase 1^-1: reverse order -> ror(state[i], r), then XOR k
#   All constants depend only on rnd and i, so we just recompute them.
#
# TAKEAWAY
#   Many rounds of reversible steps are still reversible. A hash must lose
#   information and be hard to invert. Don't roll your own crypto.

def rol(x, n):
    return ((x << n) | (x >> (8 - n))) & 0xff

def ror(x, n):
    return ((x >> n) | (x << (8 - n))) & 0xff

digest = "5f070b54361613bca31a123e95321cff154ba64f549bb34fdc7688f10efb569aed4ccbd6ba"
state = bytearray.fromhex(digest)
n = len(state)

for rnd in reversed(range(8)):
    # Phase 3^-1: undo the left rotation of the whole array
    state = state[-1:] + state[:-1]

    # Phase 2^-1: undo the chaining, backwards
    for i in range(n - 1, 0, -1):
        state[i] ^= state[i - 1]

    # Phase 1^-1: undo per-byte mangle, each step in reverse order
    for i in range(n):
        state[i] = ror(state[i], (rnd + i) & 7)
        state[i] ^= (rnd * 41 + i * 17) & 0xff

print(state.decode())
