# Challenge: "key-standard" -- DES with a guessable "standardised" key
#
# WHAT IS GIVEN
#   { "namespace": "IOTDEV", "message": "<hex ciphertext>" }
#   The author "standardised the keys for my IoT devices so they are easier to
#   program" and chose DES.
#
# THE WEAKNESS: the KEY, not the algorithm
#   DES is a block cipher (8-byte blocks, 56-bit key). It wasn't broken here --
#   the key was. "Standardised so it's easier to program" means every device's
#   key is derived from public data: namespace + a small device number, i.e.
#       key = "IOTDEV" + two digits
#   That is only ~100 possibilities, so we just try them all.
#
#   (Even without the namespace hint, DES's 56-bit key is small enough to brute
#   force with dedicated hardware/cloud -- which is exactly why DES is retired.
#   Here the keyspace collapses to a handful of guesses.)
#
# THE DES PARITY QUIRK (good exam detail)
#   A DES key is 64 bits but only 56 are used: the low bit of each byte is a
#   PARITY bit the algorithm ignores. So keys that differ only in those bits are
#   equivalent. That's why IOTDEV24, IOTDEV25, IOTDEV34, IOTDEV35 all decrypt
#   identically -- '2'/'3' and '4'/'5' differ only in that ignored low bit.
#   The canonical key is IOTDEV24.
#
# MODE
#   32 bytes = 4 DES blocks, ECB. The plaintext ends with a PKCS#7 pad byte.
#
# TAKEAWAY
#   A strong cipher with a predictable/derivable key is no protection. Keys must
#   be random and secret per device; and DES itself is obsolete (56-bit key).

from Crypto.Cipher import DES

ciphertext = bytes.fromhex(
    "74eb40cf03b84d0bc4cd2c6e0fe97fb4e70546d3e09c530d35b344e530351bac"
)
namespace = b"IOTDEV"

# Try every "namespace + two-digit device id" key and keep the readable one.
for a in range(10):
    for b in range(10):
        key = namespace + f"{a}{b}".encode()        # e.g. b"IOTDEV24"
        plaintext = DES.new(key, DES.MODE_ECB).decrypt(ciphertext)
        if b"cns{" in plaintext:
            pad = plaintext[-1]                      # strip PKCS#7 padding
            flag = plaintext[:-pad] if 1 <= pad <= 8 else plaintext
            print(f"key = {key.decode()}")
            print(flag.decode())
