# Classic Diffie–Hellman in Python

**Author:** Adel Alshappip

Alice sends Bob the number **8**. Bob sends Alice **19**. From those two public values and their own private numbers, both independently compute the same shared secret: **2**. This Python demo uses small integers so you can follow all four calculations by hand.

## Run the demo

From the directory containing `diffie–hellman.py`, run:

```bash
python3 "diffie–hellman.py"
```

With the project's existing virtual environment, the equivalent command is:

```bash
./.venv-dh/bin/python "diffie–hellman.py"
```

The script uses Python 3 built-ins and requires no external packages.

## Follow the exchange

| Step | Alice | Bob |
|---|---|---|
| 1. Set the parameters | Uses public prime `p = 23` and generator `g = 5`. Her private exponent is `a = 6`. | Uses the same public parameters. His private exponent is `b = 15`. |
| 2. Compute a public value | `A = pow(5, 6, 23) = 8` | `B = pow(5, 15, 23) = 19` |
| 3. Exchange public values | Sends `A = 8` and receives `B = 19`. | Sends `B = 19` and receives `A = 8`. |
| 4. Compute the shared secret | `pow(B, a, p) = pow(19, 6, 23) = 2` | `pow(A, b, p) = pow(8, 15, 23) = 2` |

Python's `pow(base, exponent, modulus)` performs modular exponentiation. For example, Alice computes 5⁶ = 15,625. Dividing 15,625 by 23 leaves a remainder of 8, so 8 is the public value she sends.

### Why both sides agree

Alice raises Bob's public value to her own private exponent, giving (gᵇ)ᵃ mod p. Bob raises Alice's public value to his own private exponent, giving (gᵃ)ᵇ mod p. Both expressions equal gᵃᵇ mod p. The script checks that equality with `assert alice_secret == bob_secret`.

## Expected output

```text
1. Public parameters
Both sides know p = 23 and g = 5.

2. Compute public values locally
Alice: A = 5 ** 6 mod 23 = 8
Bob:   B = 5 ** 15 mod 23 = 19

3. Exchange public values
Alice sends A = 8 to Bob.
Bob sends B = 19 to Alice.

4. Compute the shared secret locally
Alice: received B raised to her a = 19 ** 6 mod 23 = 2
Bob:   received A raised to his b = 8 ** 15 mod 23 = 2
PASS: Both computed the shared secret 2.
```

## Try it

Change only Alice's private exponent from `a = 6` to `a = 7`. Before running again, predict which public value will change. You should see Alice send **17**, Bob still send **19**, and both compute **15**.

This is a local arithmetic exercise. The script simulates both participants in one process and displays the private exponents so you can verify the math. The tiny group is for learning only.
