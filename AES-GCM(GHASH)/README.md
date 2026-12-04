# AES-128-GCM in Python

This educational implementation follows the message `ADEL ALSHAPPIP` from plaintext to ciphertext and a 128-bit authentication tag. The trace prints each AES input block, the XOR that encrypts the message, and the intermediate GHASH values that produce the tag.

## Run the demo

Place `aes.py` (the GCM driver) and `functions.py` (the AES round functions) in the same directory. From that directory, run:

```bash
python3 aes.py
```

The demo uses Python 3.8 or later and the standard library. The optional reference check at the end of this README uses the third-party `cryptography` package.

## Inputs for the worked example

| Input | Example value | Role |
|---|---|---|
| AES key | `2b7e151628aed2a6abf7158809cf4f3c` | Public practice key. In actual use the sender and receiver keep their shared key secret. |
| Nonce (IV) | `b9994d2facbf3adf1abff009` | Public 12-byte value from one example run. The script generates a fresh nonce with `secrets.token_bytes(12)`. |
| Plaintext | `ADEL ALSHAPPIP` | The 14 bytes to encrypt. |
| Additional authenticated data (AAD) | `message-id=42` | A 13-byte visible header covered by the tag. The receiver must supply these exact bytes. |

## 1. Generate the tag mask and encrypt the message

With a 12-byte nonce, GCM forms a 16-byte counter block by appending a 4-byte big-endian integer. The same AES key encrypts three different inputs. Here, `||` means byte concatenation.

| AES input | Output | Purpose |
|---|---|---|
| Sixteen zero bytes | `H = 7df76b0c1ab899b33e42f047b91b546f` | Hash subkey for GHASH |
| `J0 = nonce || 00000001` | Tag mask `5a35c323c80fb5eced35200b0676b226` | Used in the final tag calculation |
| `nonce || 00000002` | Keystream `ad1f052c696f759799abf6222291e966` | Encrypts the first message block |

Only the first 14 keystream bytes are needed here. A message longer than 16 bytes continues with the counter ending in `00000003`.

```text
Plaintext       41 44 45 4c 20 41 4c 53 48 41 50 50 49 50
XOR keystream   ad 1f 05 2c 69 6f 75 97 99 ab f6 22 22 91
= Ciphertext    ec 5b 40 60 49 2e 39 c4 d1 ea a6 72 6b c1
```

## 2. Trace GHASH one block at a time

GHASH starts with a 16-byte accumulator of zeros, called `Y0`. For each block it computes `Yi = (Y_previous XOR block_i) × H`. Multiplication takes place in the binary field GF(2¹²⁸). For these inputs, GHASH processes exactly three blocks.

| Step | 16-byte input block (hex) | Accumulator after multiplication (hex) |
|---|---|---|
| 1. AAD + 3 zero bytes | `6d6573736167652d69643d3432000000` | `649f0ca0c1e4e7c00ee1d88d0e8ba081` |
| 2. Ciphertext + 2 zero bytes | `ec5b4060492e39c4d1eaa6726bc10000` | `a7002d4a0239a296842a3ba76f55788a` |
| 3. Original bit lengths | `00000000000000680000000000000070` | `387fe696a466439134aaa379d6e8f347` |

The length block contains two 8-byte big-endian integers. The first is 13 × 8 = 104 bits (`0x68`), and the second is 14 × 8 = 112 bits (`0x70`). These lengths are measured before padding. The transmitted ciphertext is still 14 bytes. Changing the nonce changes the ciphertext, while these two length fields stay the same for messages of the same lengths.

## 3. Produce the authentication tag

```text
GHASH result    38 7f e6 96 a4 66 43 91 34 aa a3 79 d6 e8 f3 47
XOR tag mask    5a 35 c3 23 c8 0f b5 ec ed 35 20 0b 06 76 b2 26
= Final tag     62 4a 25 b5 6c 69 f6 7d d9 9f 83 72 d0 9e 41 61
```

The encryption outputs are the ciphertext and tag. To authenticate and decrypt, the receiver also needs the shared key, nonce, and AAD. A fresh nonce produces a different trace, so compare runs using their actual inputs.

## Verify a run independently

With `cryptography` installed, add this check after the driver computes `tag`. It checks the ciphertext and tag using the nonce from the current run, then verifies and decrypts the result.

```python
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

reference = AESGCM(key)
assert ciphertext + tag == reference.encrypt(nonce, message, aad)
assert reference.decrypt(nonce, ciphertext + tag, aad) == message
print("PASS: Ciphertext, tag, and recovered plaintext match.")
```

The example key and internal values are printed for study. For real data, use a vetted authenticated-encryption library, keep keys and internal values out of logs, and use a unique nonce for each encryption under the same key.

[Specification: NIST SP 800-38D, Galois/Counter Mode (GCM)](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf)
