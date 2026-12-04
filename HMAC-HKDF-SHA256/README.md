
# From Diffie–Hellman to an AES-128 Key

**Author:** Adel Alshappip

How can Alice and Bob arrive at the same 16-byte AES key without sending it to each other? This Python demo traces one answer from the Diffie–Hellman public exchange through both HMAC calls inside HKDF-SHA256. It implements SHA-256, HMAC, and single-block HKDF expansion in Python. The demo ends when Alice and Bob compare their derived keys.

## Run the demo

From the project folder, run:

```bash
python3 dh_hmac_hkdf.py
```

Python 3.8 or later is sufficient. The script uses only the standard library. Each run generates fresh private exponents and a fresh salt, so the hex values change. A successful run ends with:

```text
PASS: Alice and Bob derived the same 16-byte AES key.
```

## Follow the key derivation

1. **Agree on a secret.** Alice and Bob use the public 2048-bit prime from the ffdhe2048 group and generator 2. Alice generates private exponent `a` and shares `A = pow(2, a, P)`. Bob generates `b` and shares `B = pow(2, b, P)`. Alice computes `pow(B, a, P)` and Bob computes `pow(A, b, P)`. Both encode their result as 256 big-endian bytes. These bytes, called `Z`, are the input keying material for HKDF.
2. **Extract a pseudorandom key.** Both sides use the same public 32-byte salt as the HMAC key and their own copy of `Z` as the HMAC message. The 32-byte output is the pseudorandom key, or PRK.
3. **Expand to an AES key.** The PRK becomes the key for a second HMAC. Its message is the public context label `DH demo: Alice to Bob AES-128-GCM` followed by one byte, `0x01`. This produces the 32-byte block `T1`. AES-128 needs 16 bytes, so a single expansion block is sufficient.

| HMAC call | Key input | Message input | Output |
|---|---|---|---|
| Extract | Public salt | DH shared secret bytes | 32-byte PRK |
| Expand, block 1 | PRK | Context label followed by byte 01 | 32-byte T1 |

The corresponding lines in `derive_aes_key()` are:

```python
prk = hmac_sha256(salt, shared_bytes, trace)
t1 = hmac_sha256(prk, info + b"\x01", trace)
key = t1[:16]
```

## Read the HMAC trace

For each HMAC call, the script prints the key, message, and each intermediate byte string. SHA-256 processes 64-byte blocks. HMAC normalizes its key to a 64-byte block called `K0`, hashing an oversized key first and zero-padding shorter keys. Both HMAC keys in this demo are 32 bytes, so each receives 32 bytes of zero padding.

```text
inner_digest = SHA256((K0 XOR ipad) || message)
HMAC_output  = SHA256((K0 XOR opad) || inner_digest)
```

Here, `ipad` is byte `36` in hex repeated 64 times, `opad` is hex byte `5c` repeated 64 times, and `||` joins byte strings. Find **PRK = Extract output** in the trace and compare it with **HMAC key** under Expand. All 32 bytes should match. Finally, compare the first row of `T1` with Bob's derived AES key. Each row is 16 bytes.

## Scope

Alice and Bob are simulated locally. Private exponents, shared secrets, and derived keys are printed for study. The public exchange assumes authentic peer values. For deployed applications, use an authenticated protocol and a vetted cryptography library.

## Specifications

- [RFC 7919, Appendix A.1 — ffdhe2048 group parameters](https://www.rfc-editor.org/rfc/rfc7919#appendix-A.1)
- [RFC 4231, Section 4.2 — HMAC-SHA256 test case](https://www.rfc-editor.org/rfc/rfc4231#section-4.2)
- [RFC 5869, Appendix A.1 — HKDF-SHA256 test case](https://www.rfc-editor.org/rfc/rfc5869#appendix-A.1)
