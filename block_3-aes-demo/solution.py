# Challenge: "aes-demo" -- Double AES ("AES 2") broken by MEET-IN-THE-MIDDLE
#
# THE CLAIM
#   "Only 20-bit keys, but 2x20 = 40 bits, which should be unhackable!"
#   The data is double-encrypted:  C = E_K2( E_K1( P ) ), each key 20 bits.
#   The claim is the classic Double-DES fallacy. Double encryption does NOT
#   double the security.
#
# WHY 2x20 IS NOT 40 BITS: MEET IN THE MIDDLE
#   Brute-forcing both keys at once is 2^20 * 2^20 = 2^40 work. But split it:
#       C = E_K2(E_K1(P))   =>   E_K1(P) = D_K2(C)
#   With ONE known (P, C) pair:
#     1. For every k1 (2^20), compute mid = E_k1(P); store mid -> k1 in a table.
#     2. For every k2 (2^20), compute mid = D_k2(C); look it up in the table.
#     A match reveals (k1, k2).
#   Cost: ~2^20 + 2^20 = 2^21 time and 2^20 memory -- seconds, not years.
#   So double encryption buys only ~1 extra bit of security, not 20.
#
# GETTING A KNOWN PLAINTEXT (two block-cipher lessons in one)
#   The demo also encrypted a 48x48 32bpp BMP in ECB mode. Two tells:
#     - ECB leaks structure: the image's solid background became ONE 16-byte
#       ciphertext block repeated 162 times (the "ECB penguin" effect).
#     - The file keeps a plaintext 54-byte classic BMP header, then encrypts
#       from offset 54. The bytes at offset 54 are the BMP BITFIELD MASKS,
#       which for a standard 32bpp BI_BITFIELDS image are completely
#       predictable: R=00FF0000, G=0000FF00, B=000000FF, A=FF000000.
#   => block at offset 54 is a KNOWN plaintext/ciphertext pair for the MITM.
#   (That it decrypts the promo code too confirms the keys are right -- the
#   BMP and the promo code were encrypted with the same K1, K2.)
#
# TAKEAWAY
#   - Composing a cipher with itself (2x) does not square the keyspace; use a
#     bigger key or a proper construction (this is why we have Triple-DES with
#     specific keying, not "double-DES"). And 20-bit (even 40-bit) keys are
#     trivially brute-forced regardless.
#   - ECB leaks plaintext structure; never use it. Standard file headers make
#     excellent cribs.

from Crypto.Cipher import AES

data = open("enc.bmp", "rb").read()
promo = bytes.fromhex(
    "df7c7dfbd5e1ba2af108d658132d5f20d34de27da16375ceabd7a79cbfe7382440"
    "27a4a0b26ec498a2c223a545b9567c20bf423bb38514e6cd6f043ab9e23a84ffa6"
    "745294c224068e1cffd9e8c9e294"
)

# Known-plaintext pair from the encrypted BMP (encryption starts at offset 54):
P = bytes.fromhex("0000ff0000ff0000ff000000000000ff")  # standard 32bpp masks
C = data[54:70]                                         # their ciphertext

N = 2 ** 20
def key(small):                      # 20-bit key -> 16-byte AES key
    return small.to_bytes(3, "big") + b"\x00" * 13

# MITM step 1: table of D_k2(C) -> k2  (the "right half")
half = {AES.new(key(k2), AES.MODE_ECB).decrypt(C): k2 for k2 in range(N)}

# MITM step 2: find k1 with E_k1(P) in the table
for k1 in range(N):
    mid = AES.new(key(k1), AES.MODE_ECB).encrypt(P)
    if mid in half:
        k2 = half[mid]
        K1, K2 = key(k1), key(k2)
        # Decrypt the double-encrypted promo code: P = D_K1(D_K2(C))
        pt = AES.new(K1, AES.MODE_ECB).decrypt(
            AES.new(K2, AES.MODE_ECB).decrypt(promo)
        )
        print(f"k1_small={k1}  k2_small={k2}")
        print(pt.rstrip(b"\n").decode())
        break
