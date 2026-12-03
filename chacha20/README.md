# ChaCha20 from Scratch in Python

This project traces how ChaCha20 encrypts `ADEL ALSHAPPIP`, from the first quarter-round to the final byte-by-byte XOR. The same Python function decrypts the ciphertext by regenerating the keystream.

## Run the demo

From the folder containing `chacha20.py`, run:

```bash
python3 chacha20.py
```

The script uses Python 3.8 or later and the standard library. To try another message, change `message` in the main block.

## Follow the trace

1. **Build the initial state.** Sixteen 32-bit words hold four constants, eight key words, one counter, and three nonce words.
2. **Mix the columns.** Round 1 starts with positions `(0, 4, 8, 12)`. Each quarter-round uses addition modulo 2³², XOR, and left rotations of 16, 12, 8, and 7 bits. The trace shows each calculation and where its result is written back.
3. **Mix the diagonals.** Round 2 applies the same arithmetic to diagonal groups, starting with `(0, 5, 10, 15)`. Column and diagonal rounds alternate through round 20.
4. **Generate the keystream.** Add each original state word to its final mixed word modulo 2³². Serialize the results in little-endian order. For example, the word `e4e7f110` produces bytes `10 f1 e7 e4`.
5. **Encrypt and decrypt.** XOR each plaintext byte with one keystream byte. Decryption uses the same key, nonce, and starting counter to regenerate the stream and recover the plaintext. For messages longer than 64 bytes, the counter advances for each additional block.

## Example

The demo uses key bytes `00` through `1f` in ascending order, nonce `000000090000004a00000000`, and starting counter `1`. The 14-byte message uses the first 14 keystream bytes.

```text
Message         ADEL ALSHAPPIP
Plaintext       41 44 45 4c 20 41 4c 53 48 41 50 50 49 50
XOR keystream   10 f1 e7 e4 d1 3b 59 15 50 0f dd 1f a3 20
= Ciphertext    51 b5 a2 a8 f1 7a 15 46 18 4e 8d 4f ea 70
Recovered text  ADEL ALSHAPPIP
```

Read the first column downward. Encrypting `A` gives `0x41 ^ 0x10 = 0x51`. Decrypting that byte gives `0x51 ^ 0x10 = 0x41`, recovering `A`.

## Correctness checks

- Compare all four quarter-round output words with RFC 8439 §2.1.1.
- Compare all 64 keystream bytes with the block example in RFC 8439 §2.3.2.
- Decrypt the example ciphertext and verify that every recovered byte matches the original message.

The fixed inputs and printed key make the educational trace reproducible. For application data, use a vetted authenticated-encryption implementation and a unique nonce for each message under the same key.

[Read RFC 8439 — ChaCha20 and Poly1305 for IETF Protocols](https://www.rfc-editor.org/rfc/rfc8439.html)
