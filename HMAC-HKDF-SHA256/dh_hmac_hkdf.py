"""Educational secret-bearing trace. Run with python3 dh_hmac_hkdf.py."""
import secrets
import struct

# RFC 7919 ffdhe2048 public parameters.
P = int("""
ffffffffffffffffadf85458a2bb4a9aafdc5620273d3cf1d8b9c583ce2d3695
a9e13641146433fbcc939dce249b3ef97d2fe363630c75d8f681b202aec4617a
d3df1ed5d5fd65612433f51f5f066ed0856365553ded1af3b557135e7f57c935
984f0c70e0e68b77e2a689daf3efe8721df158a136ade73530acca4f483a797a
bc0ab182b324fb61d108a94bb2c8e3fbb96adab760d7f4681d4f42a3de394df4
ae56ede76372bb190b07a7c8ee0a6d709e02fce1cdf7e2ecc03404cd28342f61
9172fe9ce98583ff8e4f1232eef28183c3fe3b1b4c6fad733bb5fcbc2ec22005
c58ef1837d1683b2c6f34a26c1b2effa886b423861285c97ffffffffffffffff
""".replace("\n", ""), 16)
G = 2
MASK = 0xffffffff
SHA_INIT = (0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
            0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19)
K = tuple(int(word, 16) for word in """
428a2f98 71374491 b5c0fbcf e9b5dba5 3956c25b 59f111f1 923f82a4 ab1c5ed5
d807aa98 12835b01 243185be 550c7dc3 72be5d74 80deb1fe 9bdc06a7 c19bf174
e49b69c1 efbe4786 0fc19dc6 240ca1cc 2de92c6f 4a7484aa 5cb0a9dc 76f988da
983e5152 a831c66d b00327c8 bf597fc7 c6e00bf3 d5a79147 06ca6351 14292967
27b70a85 2e1b2138 4d2c6dfc 53380d13 650a7354 766a0abb 81c2c92e 92722c85
a2bfe8a1 a81a664b c24b8b70 c76c51a3 d192e819 d6990624 f40e3585 106aa070
19a4c116 1e376c08 2748774c 34b0bcb5 391c0cb3 4ed8aa4a 5b9cca4f 682e6ff3
748f82ee 78a5636f 84c87814 8cc70208 90befffa a4506ceb bef9a3f7 c67178f2
""".split())


def rotr(word, bits):
    return ((word >> bits) | (word << (32 - bits))) & MASK


def sha256(data):
    padded = data + b"\x80" + bytes((55 - len(data)) % 64)
    padded += (len(data) * 8).to_bytes(8, "big")
    state = SHA_INIT
    for start in range(0, len(padded), 64):
        words = list(struct.unpack_from(">16I", padded, start))
        for i in range(16, 64):
            x, y = words[i - 15], words[i - 2]
            s0 = rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3)
            s1 = rotr(y, 17) ^ rotr(y, 19) ^ (y >> 10)
            words.append((words[i - 16] + s0 + words[i - 7] + s1) & MASK)
        a, b, c, d, e, f, g, h = state
        for constant, word in zip(K, words):
            choose = (e & f) ^ (~e & g)
            majority = (a & b) ^ (a & c) ^ (b & c)
            t1 = h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + choose + constant + word
            t2 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + majority
            a, b, c, d, e, f, g, h = (t1 + t2) & MASK, a, b, c, (d + t1) & MASK, e, f, g
        state = tuple((old + new) & MASK for old, new in zip(state, (a,b,c,d,e,f,g,h)))
    return struct.pack(">8I", *state)


def show(label, data):
    print(f"{label} ({len(data)} bytes)")
    for i in range(0, len(data), 16):
        print("  " + data[i:i + 16].hex(" "))


def hmac_sha256(key, message, trace=False):
    short_key = sha256(key) if len(key) > 64 else key
    k0 = short_key.ljust(64, b"\0")
    inner_key = bytes(x ^ 0x36 for x in k0)
    outer_key = bytes(x ^ 0x5c for x in k0)
    inner_input = inner_key + message
    inner_digest = sha256(inner_input)
    outer_input = outer_key + inner_digest
    result = sha256(outer_input)
    if trace:
        show("HMAC key", key)
        show("HMAC message", message)
        show("K0 (normalized key)", k0)
        show("K0 XOR ipad (0x36 repeated 64 times)", inner_key)
        show("Inner SHA-256 input: inner key || message", inner_input)
        show("Inner digest", inner_digest)
        show("K0 XOR opad (0x5c repeated 64 times)", outer_key)
        show("Outer SHA-256 input: outer key || inner digest", outer_input)
        show("Outer digest = HMAC output", result)
    return result


def derive_aes_key(shared_bytes, salt, info, trace=False):
    if trace:
        print("\n2. Extract: HMAC key = salt, message = DH shared bytes")
    prk = hmac_sha256(salt, shared_bytes, trace)
    if trace:
        show("PRK = Extract output", prk)
        print("\n3. Expand: HMAC key = PRK, message = info || one byte 01")
        show("info", info)
    t1 = hmac_sha256(prk, info + b"\x01", trace)
    key = t1[:16]
    if trace:
        show("T1 = Expand block 1", t1)
        show("AES-128 key = first 16 bytes of T1", key)
    return key


def main():
    print("1. Finite-field DH (local exercise; this trace reveals secrets)")
    print("Public parameters: ffdhe2048, generator = 2, p =", hex(P))
    q = (P - 1) // 2
    a = 2 + secrets.randbelow(q - 2)
    b = 2 + secrets.randbelow(q - 2)
    A, B = pow(G, a, P), pow(G, b, P)
    width = (P.bit_length() + 7) // 8
    print("Alice's private exponent a =", hex(a))
    print("Bob's private exponent b =", hex(b))
    show("Alice sends A = g**a mod p", A.to_bytes(width, "big"))
    show("Bob sends B = g**b mod p", B.to_bytes(width, "big"))
    alice_secret = pow(B, a, P).to_bytes(width, "big")
    bob_secret = pow(A, b, P).to_bytes(width, "big")
    assert alice_secret == bob_secret
    show("Both computed Z, encoded as 256 big-endian bytes (IKM)", alice_secret)
    salt = secrets.token_bytes(32)
    info = b"DH demo: Alice to Bob AES-128-GCM"
    print("Public info label:", info.decode())
    alice_key = derive_aes_key(alice_secret, salt, info, trace=True)
    bob_key = derive_aes_key(bob_secret, salt, info)
    show("Bob's independently derived AES key", bob_key)
    assert alice_key == bob_key
    print("PASS: Alice and Bob derived the same 16-byte AES key.")


if __name__ == "__main__":
    main()
