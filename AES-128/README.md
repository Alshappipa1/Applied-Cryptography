# AES-128 Encryption & Decryption in Python

A clean, educational Python implementation of the **AES-128** (Advanced Encryption Standard) block cipher built from scratch without external cryptographic libraries.

**Author:** Adel Alshappip

---

## Project Structure

* `aes.py` — Main entry point to run encryption, decryption, and round-by-round state inspection.
* `functions.py` — Core AES transformations (`SubBytes`, `ShiftRows`, `MixColumns`, `AddRoundKey`), inverse decryption steps, Galois Field math, and key schedule logic.

## Features

* Full 10-round AES-128 encryption and decryption.
* Explicit Rijndael `S_BOX`, `INV_S_BOX`, and 4×4 `MIX_MATRIX` implementations.
* Round-by-round 4×4 column-major state printing (`print_state`) for easy debugging and verification.

## How to Run

Ensure Python 3 is installed, then run:

```bash
python3 aes.py
```

## Disclaimer

This project is intended for educational and learning purposes to demonstrate how AES-128 works internally. For production security, always use audited libraries such as `cryptography`.

