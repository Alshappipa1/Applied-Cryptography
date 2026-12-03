# Salsa20/20 from scratch in Python

Follow a message through Salsa20 encryption and decryption one word at a time. This educational implementation prints every addition, rotation, and XOR in the first column round and the first row round. It then shows the state after each remaining round and the keystream bytes used to encrypt the message.

## Run the demo

Place `salsa20.py` in your working directory and run it with Python 3.8 or later. It uses only the standard library.

```bash
python3 salsa20.py
```

The demo encrypts `ADEL ALSHAPPIP` using a 256-bit key (bytes `00` through `1f`), an 8-byte nonce (bytes `00` through `07`), and starting block counter `1`. Change `message` in the main block to try another UTF-8 input.

## Follow the round trace

The initial state holds sixteen 32-bit words. The four words of the constant `expand 32-byte k` occupy the diagonal at positions 0, 5, 10, and 15. Each quarter-round reads four positions in the order `(a, b, c, d)` and updates the words in the order `b → c → d → a`. Each update adds two words modulo 2³², rotates the sum left, and XORs it into the destination word. The rotation counts are 7, 9, 13, and 18 bits.

| Quarter-round | Round 1: columns | Round 2: rows |
|---|---|---|
| 1 | (0, 4, 8, 12) | (0, 1, 2, 3) |
| 2 | (5, 9, 13, 1) | (5, 6, 7, 4) |
| 3 | (10, 14, 2, 6) | (10, 11, 8, 9) |
| 4 | (15, 3, 7, 11) | (15, 12, 13, 14) |

To see how rounds connect, follow position 0. It starts as `61707865` in the first column, becomes `d9f78448` after that quarter-round, and enters the first row with that updated value.

After ten column-and-row pairs, the block function adds the original state back word by word and writes each result as four little-endian bytes. This produces 64 keystream bytes. Longer messages advance the block counter every 64 bytes.

## Example output

The message is 14 bytes long, so encryption uses the first 14 keystream bytes. Read the rows vertically to follow each XOR.

```text
Input bytes    41 44 45 4c 20 41 4c 53 48 41 50 50 49 50
XOR keystream  a1 3a 2b 59 d9 04 7b 8d be b9 3e c4 b7 8c
= Output bytes e0 7e 6e 15 f9 45 37 de f6 f8 6e 94 fe dc

Ciphertext: e0 7e 6e 15 f9 45 37 de f6 f8 6e 94 fe dc
Recovered:  ADEL ALSHAPPIP
PASS: Recovered the original message.
```

For the first letter, encryption gives `0x41 ^ 0xa1 = 0xe0`. Decryption gives `0xe0 ^ 0xa1 = 0x41`, recovering `A`. Pass the ciphertext bytes directly to the same function in the order printed:

```python
ciphertext = salsa20(plaintext, key, nonce, counter, trace=True)
recovered = salsa20(ciphertext, key, nonce, counter)
```

## Verification

Running the script checks the published quarter-round example for input `(1, 0, 0, 0)` and verifies that decrypting the demo ciphertext recovers every original byte. The example ciphertext was also checked independently against libsodium.

The demo prints its fixed key and keystream for study. For real messages, use a vetted authenticated-encryption implementation and a unique nonce for each message under the same key.

[Daniel J. Bernstein's Salsa20 specification](https://cr.yp.to/snuffle/spec.pdf)
