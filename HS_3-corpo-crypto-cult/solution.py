# Challenge: "corpo-crypto-cult" -- keystream reuse in Office '97 (RC4)
#
# WHAT IS GIVEN
#   excel.enc, word.enc : two ciphertexts (hex), one per document
#   Picture.jpeg        : a photo of the Excel file open on screen
#   desc                : "same password for everything", old Office '97 (RC4)
#
# THE WEAKNESS
#   Old Office (97/2000) encrypts with RC4, a STREAM cipher: it builds a
#   keystream KS from (password + salt) and XORs it with the data.
#       C_excel = P_excel XOR KS
#       C_word  = P_word  XOR KS
#   Reusing the same password (with weak/repeated salting) reuses the SAME
#   keystream for both files -> a classic "two-time pad". The keystream,
#   and therefore the password, cancels out:
#       C_excel XOR C_word = P_excel XOR P_word
#
# WHY THE PHOTO MATTERS (known-plaintext attack)
#   We can't invent KS, but the attacker PHOTOGRAPHED the Excel file, so we
#   know P_excel. That gives us the keystream, and the keystream decrypts
#   the secret Word document (which holds the flag):
#       KS     = C_excel XOR P_excel
#       P_word = C_word  XOR KS
#
#   We must reconstruct P_excel EXACTLY (headers, separators, spacing) --
#   one wrong byte corrupts KS from that point on. That's the "follow the
#   exact office jargon" hint. The exact layout (CSV, leading newline, no
#   trailing newline) was found by CRIB DRAGGING: sliding guessed words
#   along C_excel XOR C_word, where a correct guess for one file reveals
#   the other file's text (e.g. "EmployeeID" <-> "CONFIDENTIAL").
#
# COVERAGE LIMIT
#   KS is only as long as the known file (196 bytes). Word is 489 bytes, so
#   only its first 196 bytes are recoverable. The flag sits at offset 33,
#   well inside that window.
#
# TAKEAWAY
#   Any stream cipher (RC4, AES-CTR, ChaCha20) is broken by keystream reuse.
#   Same key/password + same (or missing) nonce/salt = two-time pad.

def load(path):
    return bytes.fromhex("".join(open(path).read().split()))

c_excel = load("excel.enc")
c_word  = load("word.enc")

# Known plaintext: the Excel content read off the photographed screen.
# CSV, leading newline, no trailing newline.
p_excel = (
    "\n"
    "EmployeeID,UniversityDepartment,QuarterlyBudget,Status,Project\n"
    "1033,Finance,6700,Approved,5592\n"
    "1040,Operations,42000,Pending,5501\n"
    "1044,Security,9001,Approved,5502\n"
    "1022,IT Support,1000,Review,5555"
).encode()

# Recover the shared keystream from the known (plaintext, ciphertext) pair
keystream = bytes(a ^ b for a, b in zip(c_excel, p_excel))

# Decrypt the Word document (only as far as the keystream reaches)
p_word = bytes(a ^ b for a, b in zip(c_word, keystream))

print(p_word.decode("latin1"))
