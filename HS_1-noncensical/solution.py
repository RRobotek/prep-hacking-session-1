# Challenge: "noncensical" -- AES-CTR nonce reuse
#
# WHAT IS GIVEN
#   - known_message.txt     : a plaintext P1 we can read
#   - ciphertext_known.hex  : C1 = Enc(key, nonce, P1)
#   - ciphertext_flag.hex   : C2 = Enc(key, nonce, P2), where P2 is the flag
#   Both were encrypted with the SAME key and the SAME nonce (see challenge.py).
#
# HOW CTR MODE WORKS
#   CTR turns AES into a stream cipher. AES encrypts counter blocks
#   (nonce || 0, nonce || 1, ...) to produce a keystream KS, and the
#   message is simply XORed with it:
#       C = P XOR KS
#   The keystream depends only on (key, nonce), never on the message.
#
# WHY IT BREAKS
#   Same key + same nonce  ->  same keystream for both messages:
#       C1 = P1 XOR KS
#       C2 = P2 XOR KS
#   This is a "two-time pad". Using x XOR x = 0:
#       P1 XOR C1 = KS                     (recover the keystream)
#       C2 XOR KS = P2                     (decrypt the flag)
#   Or in one step:  P2 = C1 XOR C2 XOR P1
#   We never need the AES key -- AES itself isn't broken, it's misused.
#
#   Limitation: we only recover as many keystream bytes as we have known
#   plaintext (123 here). The flag is 41 bytes, so that's enough.
#
# FIX
#   Never reuse a nonce with the same key in CTR/GCM/stream ciphers.
#   Use a fresh nonce per message and send it alongside the ciphertext.

p1 = open("known_message.txt", "rb").read()
c1 = bytes.fromhex(open("ciphertext_known.hex").read().strip())
c2 = bytes.fromhex(open("ciphertext_flag.hex").read().strip())

# Recover the keystream from the known plaintext/ciphertext pair
keystream = bytes(a ^ b for a, b in zip(p1, c1))

# Decrypt the flag with that keystream (zip stops at the shorter length)
flag = bytes(a ^ b for a, b in zip(c2, keystream))

print(flag.decode())
