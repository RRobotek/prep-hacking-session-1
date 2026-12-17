#!/usr/bin/env python3
"""RC4 (Office '97) keystream reuse: same password -> same keystream for both
files. We photographed the Excel sheet (known plaintext), so keystream =
C_excel XOR P_excel, and that decrypts the secret Word doc.

Kit version — imports from symkit (two_time_pad). Annotated: solution.py.
The exact P_excel layout (CSV, leading newline, no trailing newline) was found
by crib dragging — see symkit.crib_drag() if you need to rediscover it.
"""
import sys
import pathlib

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(next(p for p in [HERE, *HERE.parents] if (p / "symkit.py").exists())))
from symkit import *                                              # noqa: E402

c_excel = load_hex(HERE / "excel.enc")
c_word = load_hex(HERE / "word.enc")

# Known plaintext read off the photographed Excel screen (reconstruct EXACTLY).
p_excel = (
    "\n"
    "EmployeeID,UniversityDepartment,QuarterlyBudget,Status,Project\n"
    "1033,Finance,6700,Approved,5592\n"
    "1040,Operations,42000,Pending,5501\n"
    "1044,Security,9001,Approved,5502\n"
    "1022,IT Support,1000,Review,5555"
).encode()

print(two_time_pad(c_excel, p_excel, c_word).decode("latin1"))
