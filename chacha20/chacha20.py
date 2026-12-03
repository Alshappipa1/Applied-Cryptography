"""
===============================================================================
Project:     Chacha20 Encryption & Decryption in Python
File:        aes.py
Author:      Adel Alshappip
Date:        December 2026
===============================================================================
"""


import struct

MASK32 = 0xffffffff

COLUMNS = (
    (0, 4, 8, 12),
    (1, 5, 9, 13),
    (2, 6, 10, 14),
    (3, 7, 11, 15),
)

DIAGONALS = (
    (0, 5, 10, 15),
    (1, 6, 11, 12),
    (2, 7, 8, 13),
    (3, 4, 9, 14),
)


def print_state(label, state):
    print(f"\n{label}")
    for start in range(0, 16, 4):
        row = state[start:start + 4]
        print("  ".join(f"{word:08x}" for word in row))


def rotate_left(value, bits):
    return ((value << bits) | (value >> (32 - bits))) & MASK32


def quarter_round(a, b, c, d, *, trace=False):
    def show_state():
        print(f"  State: a={a:08x}  b={b:08x}  c={c:08x}  d={d:08x}")

    def add(x, y, description):
        result = (x + y) & MASK32
        if trace:
            print(f"  {description}: {x:08x} + {y:08x} = {result:08x}")
        return result

    def xor_and_rotate(x, y, bits, description):
        mixed = x ^ y
        result = rotate_left(mixed, bits)
        if trace:
            print(f"  {description}: {x:08x} ^ {y:08x} = {mixed:08x}")
            print(f"  Rotate {mixed:08x} left by {bits} bits -> {result:08x}")
        return result

    if trace:
        print("  Read the four selected words into a, b, c, and d.")
        print("  All values are hexadecimal. Each addition keeps 32 bits.")
        show_state()
        print("\nStep 1: Update a, then use the new a to update d.")
    a = add(a, b, "a = a + b")
    d = xor_and_rotate(d, a, 16, "d XOR new a")
    if trace:
        show_state()

    if trace:
        print("\nStep 2: Update c, then use the new c to update b.")
    c = add(c, d, "c = c + d")
    b = xor_and_rotate(b, c, 12, "b XOR new c")
    if trace:
        show_state()

    if trace:
        print("\nStep 3: Update a and d again, this time rotating by 8 bits.")
    a = add(a, b, "a = a + b")
    d = xor_and_rotate(d, a, 8, "d XOR new a")
    if trace:
        show_state()

    if trace:
        print("\nStep 4: Update c and b again, this time rotating by 7 bits.")
    c = add(c, d, "c = c + d")
    b = xor_and_rotate(b, c, 7, "b XOR new c")
    if trace:
        show_state()
        print("  Quarter-round complete. Return these four updated words.")

    return a, b, c, d


def chacha20_block(key, nonce, counter, *, trace=False):
    """Generate 64 keystream bytes for one counter value."""
    if len(key) != 32:
        raise ValueError("ChaCha20 requires a 32-byte key.")
    if len(nonce) != 12:
        raise ValueError("IETF ChaCha20 requires a 12-byte nonce.")
    if not 0 <= counter <= MASK32:
        raise ValueError("The block counter must fit in 32 bits.")

    # Build the 16-word state: 4 constants, 8 key words,
    # 1 counter word, and 3 nonce words.
    initial = [
        *struct.unpack("<4I", b"expand 32-byte k"),
        *struct.unpack("<8I", key),
        counter,
        *struct.unpack("<3I", nonce),
    ]
    state = initial.copy()

    if trace:
        print_state("Initial state", initial)

    for round_number in range(1, 21):
        is_column_round = round_number % 2 == 1
        groups = COLUMNS if is_column_round else DIAGONALS
        kind = "columns" if is_column_round else "diagonals"
        show_steps = trace and round_number == 1

        if show_steps:
            print("\nRound 1 processes the four columns from left to right.")

        for number, (a, b, c, d) in enumerate(groups, start=1):
            if show_steps:
                print(f"\nRound 1 | Quarter-round {number}/4")
                print(f"Read column {number} from positions {a}, {b}, {c}, {d}.")

            # Read the four words, mix them, and write each result
            # back into the same position it came from.
            state[a], state[b], state[c], state[d] = quarter_round(
                state[a], state[b], state[c], state[d],
                trace=show_steps,
            )

            if show_steps:
                print(
                    f"Write back: [{a}]={state[a]:08x}  [{b}]={state[b]:08x}  "
                    f"[{c}]={state[c]:08x}  [{d}]={state[d]:08x}"
                )
                if number < 4:
                    print_state(f"Matrix after updating column {number}", state)

        # This runs after all four quarter-rounds finish.
        if trace:
            print_state(f"After round {round_number} ({kind})", state)

    # After round 20, add each original word to its mixed word.
    final = [
        (mixed + original) & MASK32
        for mixed, original in zip(state, initial)
    ]

    # Write each 32-bit word as four little-endian bytes.
    keystream = struct.pack("<16I", *final)
    if trace:
        print_state("After adding the original state", final)
        print("\n64-byte keystream (little-endian bytes)")
        for start in range(0, 64, 16):
            row = keystream[start:start + 16]
            print(f"  Bytes {start:02d}-{start + 15:02d}   {row.hex(' ')}")

    return keystream


def chacha20(data, key, nonce, counter=1, *, trace=False):
    """Encrypt plaintext or decrypt ciphertext with the same operation."""
    if len(key) != 32 or len(nonce) != 12:
        raise ValueError("Use a 32-byte key and a 12-byte nonce.")
    block_count = (len(data) + 63) // 64
    if not 0 <= counter <= MASK32 or counter + block_count > 2**32:
        raise ValueError("The requested data exceeds the counter range.")

    output = bytearray()

    for block_number, start in enumerate(range(0, len(data), 64)):
        chunk = data[start:start + 64]
        stream = chacha20_block(
            key, nonce, counter + block_number, trace=trace
        )
        used_stream = stream[:len(chunk)]
        result = bytes(a ^ b for a, b in zip(chunk, used_stream))
        output.extend(result)

        if trace:
            print(f"\nXOR calculation for block {block_number + 1}")
            print(f"Input bytes     {chunk.hex(' ')}")
            print(f"XOR keystream   {used_stream.hex(' ')}")
            print(f"= Output bytes  {result.hex(' ')}")

    return bytes(output)


if __name__ == "__main__":
    # 1. Define the message and inputs once.
    message = "ADEL ALSHAPPIP"
    plaintext = message.encode("utf-8")

    key = bytes(range(32))
    nonce = bytes.fromhex("00000009 0000004a 00000000")
    counter = 1
    constant = b"expand 32-byte k"

    print("========== ChaCha20 inputs ==========")
    print(f"Message         {message}")
    print(f"Length          {len(plaintext)} bytes")
    print(f"Plaintext (hex) {plaintext.hex(' ')}")
    print(f"Key (hex)       {key.hex(' ')}")
    print(f"Constant        {constant.decode('ascii')}")
    print(f"Constant (hex)  {constant.hex(' ')}")
    print(f"Counter         {counter}")
    print(f"Nonce (hex)     {nonce.hex(' ')}")

    # 2. Check the implementation against the RFC 8439 examples.
    # These tests have their own fixed inputs so you can change the demo above.
    print("\n========== RFC 8439 checks ==========")

    actual_words = quarter_round(
        0x11111111, 0x01020304, 0x9b8d6f43, 0x01234567
    )
    expected_words = (
        0xea2a92f4, 0xcb1cf8ce, 0x4581472e, 0x5881c4bb
    )
    assert actual_words == expected_words, "Quarter-round test failed."
    print("PASS: Quarter-round matches the RFC example.")

    test_key = bytes(range(32))
    test_nonce = bytes.fromhex("00000009 0000004a 00000000")
    expected_stream = bytes.fromhex("""
        10 f1 e7 e4 d1 3b 59 15 50 0f dd 1f a3 20 71 c4
        c7 d1 f4 c7 33 c0 68 03 04 22 aa 9a c3 d4 6c 4e
        d2 82 64 46 07 9f aa 09 14 c2 d7 05 d9 8b 02 a2
        b5 12 9c d1 de 16 4e b9 cb d0 83 e8 a2 50 3c 4e
    """)
    actual_stream = chacha20_block(test_key, test_nonce, 1)
    assert actual_stream == expected_stream, "Keystream block test failed."
    print("PASS: All 64 keystream bytes match the RFC example.")

    # 3. Encrypt once and show the round trace.
    print("\n========== Encryption trace ==========")
    ciphertext = chacha20(plaintext, key, nonce, counter, trace=True)

    # 4. Decrypt once using the same key, nonce, and starting counter.
    recovered = chacha20(ciphertext, key, nonce, counter)

    # 5. Print the results and verify every recovered byte.
    print("\n========== Encryption and decryption ==========")
    print(f"Original text    {message}")
    print(f"Plaintext (hex)  {plaintext.hex(' ')}")
    print(f"Ciphertext (hex) {ciphertext.hex(' ')}")
    print(f"Recovered (hex)  {recovered.hex(' ')}")

    assert recovered == plaintext, "Decryption did not recover the input."
    print(f"Recovered text   {recovered.decode('utf-8')}")
    print("PASS: Decryption recovered the original message.")
    
    
