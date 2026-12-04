"""
===============================================================================
Project:     Diffie–Hellman in Python (Classic Diffie–Hellman with small numbers for tracing the arithmetic.)
File:        aes.py
Author:      Adel Alshappip
Date:        December 2026
===============================================================================
"""


if __name__ == "__main__":
    p = 23  # Public prime modulus
    g = 5   # Public generator
    a = 6   # Alice's private exponent (edit for practice)
    b = 15  # Bob's private exponent (edit for practice)

    print("1. Public parameters")
    print(f"Both sides know p = {p} and g = {g}.")

    print("\n2. Compute public values locally")
    A = pow(g, a, p)
    B = pow(g, b, p)
    print(f"Alice: A = {g} ** {a} mod {p} = {A}")
    print(f"Bob:   B = {g} ** {b} mod {p} = {B}")

    print("\n3. Exchange public values")
    print(f"Alice sends A = {A} to Bob.")
    print(f"Bob sends B = {B} to Alice.")

    print("\n4. Compute the shared secret locally")
    alice_secret = pow(B, a, p)
    bob_secret = pow(A, b, p)
    print(f"Alice: received B raised to her a = {B} ** {a} mod {p} = {alice_secret}")
    print(f"Bob:   received A raised to his b = {A} ** {b} mod {p} = {bob_secret}")

    assert alice_secret == bob_secret, "The secrets differ."
    print(f"PASS: Both computed the shared secret {alice_secret}.")

