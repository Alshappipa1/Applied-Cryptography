# One-Time Pad (OTP) — From-Scratch Implementation

## Overview

The One-Time Pad (OTP) is a symmetric encryption algorithm that uses the XOR operation for both encryption and decryption.

It provides mathematically proven perfect secrecy when the secret key is truly random, equal in length to the plaintext, kept secret, and never reused.

This project demonstrates an educational implementation of OTP in Python without external libraries.

## Objectives

- Understand the fundamentals of symmetric encryption.
- Implement encryption and decryption using XOR.
- Generate a fresh random secret key.
- Understand perfect secrecy.
- Verify successful plaintext recovery.
- Understand the security requirements and practical limitations of OTP.

## Input Parameters

| Parameter | Value |
|---|---|
| Plaintext | ADEL ALSHAPPIP |
| Plaintext size | 14 bytes (112 bits) |
| Secret key size | 14 bytes (112 bits) |
| Key generation | Python `secrets.token_bytes()` |
| Mathematical operation | XOR |
| Encryption type | Symmetric |
| Padding | Not required |

## How It Works

### Encryption

1. Convert the plaintext into bytes.
2. Generate a random secret key equal to the plaintext length.
3. Perform XOR between each plaintext byte and its corresponding key byte.
4. Generate the ciphertext.

```text
Ciphertext = Plaintext XOR Secret Key
```

### Decryption

1. Use the same secret key.
2. Perform XOR between each ciphertext byte and its corresponding key byte.
3. Recover the original plaintext.

```text
Plaintext = Ciphertext XOR Secret Key
```

## Simple Example

### Encryption

```text
Plaintext  = 01000001
Secret Key = 10110110
             -------- XOR
Ciphertext = 11110111
```

### Decryption

```text
Ciphertext = 11110111
Secret Key = 10110110
             -------- XOR
Plaintext  = 01000001
```

## Usage

```bash
python3 one_time_pad.py
```

## Security Requirements

- The secret key must be truly random.
- The secret key must be equal in length to the plaintext.
- The secret key must remain confidential.
- The secret key must never be reused.

## Security Limitations

Although OTP theoretically provides perfect secrecy, its key generation, distribution, and storage requirements make it impractical for most modern applications.

OTP provides confidentiality but does not provide message authentication or integrity protection.

This implementation uses a cryptographically secure pseudorandom generator for educational purposes rather than a guaranteed true-random source. Therefore, it does not claim theoretical perfect secrecy.

## Relationship to Modern Cryptography

OTP shares a fundamental concept with modern stream ciphers such as ChaCha20 and Salsa20: encryption and decryption using XOR.

However, OTP requires a truly random key equal to the message length, while modern stream ciphers generate a pseudorandom keystream from a fixed-length secret key.

This project is intended for educational purposes and cryptographic research practice only.
