# Hill Cipher — From-Scratch Implementation

## Overview

The Hill Cipher is a classical symmetric encryption algorithm that uses matrix multiplication and modular arithmetic to encrypt and decrypt messages.

This project implements the Hill Cipher from scratch in Python without external libraries.

## Objectives

- Understand matrix-based encryption and decryption.
- Calculate the modular inverse of a secret key matrix.
- Implement matrix multiplication and modular arithmetic.
- Verify successful plaintext recovery.
- Understand the security limitations of classical encryption.

## Input Parameters

| Parameter | Value |
|---|---|
| Plaintext | ADEL ALSHAPPIP |
| Key matrix size | 2 × 2 |
| Block size | 2 characters |
| Modulus | 26 |
| Alphabet | A–Z |

### Secret Key Matrix

```text
K = [3  3]
    [2  5]
```

### Inverse Key Matrix

```text
K⁻¹ = [15  17]
      [20   9]
```

The inverse key matrix is calculated directly from the original secret key matrix.

## How It Works

### Encryption

1. Convert plaintext characters into numerical values (A = 0, ..., Z = 25).
2. Divide the plaintext into two-character blocks.
3. Multiply each block by the secret key matrix.
4. Apply modulo 26.
5. Convert the resulting values into ciphertext characters.

```text
Ciphertext = (K × Plaintext) mod 26
```

### Decryption

1. Calculate the modular inverse of the secret key matrix.
2. Convert ciphertext characters into numerical values.
3. Multiply each block by the inverse key matrix.
4. Apply modulo 26.
5. Recover the original normalized plaintext.

```text
Plaintext = (K⁻¹ × Ciphertext) mod 26
```

## Usage

```bash
python3 hill_cipher.py
```

## Security Considerations

The Hill Cipher is vulnerable to known-plaintext attacks due to its linear mathematical structure. It is not suitable for modern secure communication.

This implementation is intended for educational purposes and cryptographic research practice.
