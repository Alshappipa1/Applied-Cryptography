"""Trace Salsa20/20 with a 256-bit key and an 8-byte nonce."""
import struct

MASK = 0xffffffff
CONSTANT = b"expand 32-byte k"
COLUMNS = ((0, 4, 8, 12), (5, 9, 13, 1), (10, 14, 2, 6), (15, 3, 7, 11))
ROWS = ((0, 1, 2, 3), (5, 6, 7, 4), (10, 11, 8, 9), (15, 12, 13, 14))


def show_state(label, state):
    print(f"\n{label}")
    for start in range(0, 16, 4):
        print("  ".join(f"{word:08x}" for word in state[start:start + 4]))


def quarter_round(a, b, c, d, *, trace=False):
    def update(name, old, left, right, bits):
        total = (left + right) & MASK
        rotated = ((total << bits) | (total >> (32 - bits))) & MASK
        result = old ^ rotated
        if trace:
            print(f"  {name}: add {left:08x} + {right:08x} -> {total:08x}; "
                  f"rotate left {bits} -> {rotated:08x}; "
                  f"XOR {old:08x} -> {result:08x}")
        return result

    b = update("b", b, a, d, 7)
    c = update("c", c, b, a, 9)
    d = update("d", d, c, b, 13)
    a = update("a", a, d, c, 18)
    return a, b, c, d


def salsa20_block(key, nonce, counter, *, trace=False):
    if len(key) != 32 or len(nonce) != 8:
        raise ValueError("Use a 32-byte key and an 8-byte nonce.")
    if not 0 <= counter < 2**64:
        raise ValueError("Counter must fit in 64 bits.")

    k = struct.unpack("<8I", key)
    n = struct.unpack("<2I", nonce)
    c = struct.unpack("<4I", CONSTANT)
    initial = [
        c[0], k[0], k[1], k[2],
        k[3], c[1], n[0], n[1],
        counter & MASK, counter >> 32, c[2], k[4],
        k[5], k[6], k[7], c[3],
    ]
    state = initial.copy()
    if trace:
        show_state(f"Initial state for counter {counter}", state)

    for r in range(1, 21):
        groups = COLUMNS if r % 2 else ROWS
        kind = "column" if r % 2 else "row"
        detailed = trace and r <= 2
        for number, (a, b, c_idx, d) in enumerate(groups):
            if detailed:
                print(f"\nRound {r}, {kind} {number}, positions {(a, b, c_idx, d)}")
            words = quarter_round(state[a], state[b], state[c_idx], state[d],
                                  trace=detailed)
            state[a], state[b], state[c_idx], state[d] = words
        if trace:
            show_state(f"After round {r} ({kind}s)", state)

    final = [(x + y) & MASK for x, y in zip(state, initial)]
    stream = struct.pack("<16I", *final)
    if trace:
        show_state("After adding the original state", final)
        print("\n64-byte keystream")
        for start in range(0, 64, 16):
            print(stream[start:start + 16].hex(" "))
    return stream


def salsa20(data, key, nonce, counter=0, *, trace=False):
    """Encrypt or decrypt bytes using the same starting counter."""
    if len(key) != 32 or len(nonce) != 8:
        raise ValueError("Use a 32-byte key and an 8-byte nonce.")
    blocks = (len(data) + 63) // 64
    if not 0 <= counter < 2**64 or counter + blocks > 2**64:
        raise ValueError("Counter out of range.")

    output = bytearray()
    for block_number, start in enumerate(range(0, len(data), 64)):
        chunk = data[start:start + 64]
        stream = salsa20_block(key, nonce, counter + block_number, trace=trace)
        used = stream[:len(chunk)]
        result = bytes(a ^ b for a, b in zip(chunk, used))
        output.extend(result)
        if trace:
            print(f"\nInput bytes    {chunk.hex(' ')}")
            print(f"XOR keystream  {used.hex(' ')}")
            print(f"= Output bytes {result.hex(' ')}")
    return bytes(output)


if __name__ == "__main__":
    message = "ADEL ALSHAPPIP"
    plaintext = message.encode("utf-8")
    key = bytes(range(32))
    nonce = bytes(range(8))
    counter = 1

    print("Message:  ", message)
    print("Key:      ", key.hex(" "))
    print("Constant: ", CONSTANT.decode("ascii"))
    print("Nonce:    ", nonce.hex(" "))
    print("Counter:  ", counter)

    assert quarter_round(1, 0, 0, 0) == (
        0x08008145, 0x00000080, 0x00010200, 0x20500000
    )
    ciphertext = salsa20(plaintext, key, nonce, counter, trace=True)
    recovered = salsa20(ciphertext, key, nonce, counter)
    assert recovered == plaintext
    print("\nCiphertext:", ciphertext.hex(" "))
    print("Recovered: ", recovered.decode("utf-8"))
    print("PASS: Recovered the original message.")
