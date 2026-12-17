# Challenge: "block_2-noncense" -- AES-CTR nonce reuse (again)
#
# THE POINT OF THIS ONE
#   AES is a BLOCK cipher, yet this challenge lives in the "block" series to
#   drive home a key idea: CTR mode turns a block cipher into a STREAM cipher.
#   AES never touches the message -- it encrypts the counter blocks
#   (nonce || 0, nonce || 1, ...) to make a keystream KS, and then:
#       ciphertext = plaintext XOR KS
#   So "stream vs block" is about the MODE, not the algorithm, and AES-CTR has
#   the exact same fragility as any stream cipher.
#
# THE BUG: NONCE REUSE ("those nonces are nonsense")
#   The same key + same nonce were used for both messages, so both share the
#   same keystream -> a two-time pad:
#       C_known = P_known XOR KS
#       C_flag  = P_flag  XOR KS
#   We know P_known, so the keystream cancels out:
#       P_flag = C_known XOR P_known XOR C_flag
#   No AES key required. (The known plaintext, 85 bytes, is longer than the
#   37-byte flag ciphertext, so the recovered keystream fully covers it.)
#
# TAKEAWAY
#   Same as the AES-CTR and the stream challenges: a nonce must be unique per
#   (key, message). Reuse breaks confidentiality regardless of how strong the
#   underlying block cipher is.

p_known = open("known_message.txt", "rb").read().rstrip(b"\n")
c_known = bytes.fromhex(open("ciphertext_known.hex").read().strip())
c_flag  = bytes.fromhex(open("ciphertext_flag.hex").read().strip())

# P_flag = C_known XOR P_known XOR C_flag  (zip stops at the 37-byte flag)
flag = bytes(ck ^ pk ^ cf for ck, pk, cf in zip(c_known, p_known, c_flag))

print(flag.decode())
