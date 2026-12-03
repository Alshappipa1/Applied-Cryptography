"""
===============================================================================
Project:     AES-128 Encryption & Decryption in Python
File:        aes.py
Author:      Adel Alshappip
Date:        December 2026
===============================================================================
"""

# Build the inverse S-box from your existing S_BOX.
S_BOX = bytes.fromhex("""
    63 7c 77 7b f2 6b 6f c5 30 01 67 2b fe d7 ab 76
    ca 82 c9 7d fa 59 47 f0 ad d4 a2 af 9c a4 72 c0
    b7 fd 93 26 36 3f f7 cc 34 a5 e5 f1 71 d8 31 15
    04 c7 23 c3 18 96 05 9a 07 12 80 e2 eb 27 b2 75
    09 83 2c 1a 1b 6e 5a a0 52 3b d6 b3 29 e3 2f 84
    53 d1 00 ed 20 fc b1 5b 6a cb be 39 4a 4c 58 cf
    d0 ef aa fb 43 4d 33 85 45 f9 02 7f 50 3c 9f a8
    51 a3 40 8f 92 9d 38 f5 bc b6 da 21 10 ff f3 d2
    cd 0c 13 ec 5f 97 44 17 c4 a7 7e 3d 64 5d 19 73
    60 81 4f dc 22 2a 90 88 46 ee b8 14 de 5e 0b db
    e0 32 3a 0a 49 06 24 5c c2 d3 ac 62 91 95 e4 79
    e7 c8 37 6d 8d d5 4e a9 6c 56 f4 ea 65 7a ae 08
    ba 78 25 2e 1c a6 b4 c6 e8 dd 74 1f 4b bd 8b 8a
    70 3e b5 66 48 03 f6 0e 61 35 57 b9 86 c1 1d 9e
    e1 f8 98 11 69 d9 8e 94 9b 1e 87 e9 ce 55 28 df
    8c a1 89 0d bf e6 42 68 41 99 2d 0f b0 54 bb 16
""")

RCON = (0x01, 0x02, 0x04, 0x08, 0x10,
        0x20, 0x40, 0x80, 0x1b, 0x36)
        
def make_next_round_key(previous_key, round_number):
    words = [previous_key[i:i + 4] for i in range(0, 16, 4)]

    last_word = words[3]
    rotated = last_word[1:] + last_word[:1]
    transformed = bytearray(sub_bytes(rotated))
    transformed[0] ^= RCON[round_number - 1]

    previous_word = transformed
    new_key = bytearray()

    for word in words:
        new_word = bytes(a ^ b for a, b in zip(word, previous_word))
        new_key.extend(new_word)
        previous_word = new_word

    return bytes(new_key)

def sub_bytes(state):
    return bytes(S_BOX[value] for value in state)


def print_state(label, state):
    print(f"\n{label}")
    print("Bytes:", state.hex(" "))
    print("Matrix:")
    for row in range(4):
        print("   ", state[row::4].hex(" "))


def add_round_key(state, round_key):
    return bytes(a ^ b for a, b in zip(state, round_key)) # ^ for XOR


def sub_bytes(state):
    new_bytes = []                  # 1. Start with an empty list
    print("state", state)
    for value in state:             # 2. Look at one byte at a time
        print("value: ",value)
        swapped = S_BOX[value]      # 3. Find its replacement in the S_BOX chart
        print("ADEL",swapped)
        new_bytes.append(swapped)   # 4. Save the new byte to our list
        
    return bytes(new_bytes)         # 5. Bundle the list back into a bytes block



def shift_rows(state):
    result = bytearray(16)
    for row in range(4):
        # Every fourth byte belongs to the same row.
        current_row = state[row::4]
        rotated_row = current_row[row:] + current_row[:row]
        result[row::4] = rotated_row
    return bytes(result)


def multiply_by_2(value):
    # Multiplication by 2 in the AES finite field.
    shifted = (value << 1) & 0xff
    if value & 0x80:
        shifted ^= 0x1b
    return shifted


def multiply_by_3(value):
    return multiply_by_2(value) ^ value


def mix_columns(state):
    result = bytearray()
    for start in range(0, 16, 4):
        a, b, c, d = state[start:start + 4]
        result.extend([
            multiply_by_2(a) ^ multiply_by_3(b) ^ c ^ d,
            a ^ multiply_by_2(b) ^ multiply_by_3(c) ^ d,
            a ^ b ^ multiply_by_2(c) ^ multiply_by_3(d),
            multiply_by_3(a) ^ b ^ c ^ multiply_by_2(d),
        ])
    return bytes(result)
        
        
INV_S_BOX = bytearray(256)
for original_byte, substituted_byte in enumerate(S_BOX):
    INV_S_BOX[substituted_byte] = original_byte


def inverse_sub_bytes(state):
    return bytes(INV_S_BOX[value] for value in state)


def inverse_shift_rows(state):
    result = bytearray(16)
    for row in range(4):
        current_row = state[row::4]
        # Rotate right by the row number to undo the left rotation.
        result[row::4] = current_row[-row:] + current_row[:-row]
    return bytes(result)


def field_multiply(value, factor):
    # Reuse multiply_by_2() from your encryption code.
    result = 0
    while factor:
        if factor & 1:
            result ^= value
        value = multiply_by_2(value)
        factor >>= 1
    return result


def inverse_mix_columns(state):
    matrix = (
        (14, 11, 13,  9),
        ( 9, 14, 11, 13),
        (13,  9, 14, 11),
        (11, 13,  9, 14),
    )

    result = bytearray()
    for start in range(0, 16, 4):
        column = state[start:start + 4]
        for row in matrix:
            value = 0
            for byte, factor in zip(column, row):
                value ^= field_multiply(byte, factor)
            result.append(value)
    return bytes(result)


def decrypt_block(ciphertext, key):
    if len(ciphertext) != 16 or len(key) != 16:
        raise ValueError("AES-128 needs a 16-byte block and a 16-byte key.")

    # round_keys[0] is the original key. Generate keys 1 through 10.
    round_keys = [key]
    for round_number in range(1, 11):
        next_key = make_next_round_key(round_keys[-1], round_number)
        round_keys.append(next_key)

    # Undo the last AddRoundKey from encryption.
    state = add_round_key(ciphertext, round_keys[10])

    for round_number in range(9, 0, -1):
        state = inverse_shift_rows(state)
        state = inverse_sub_bytes(state)
        state = add_round_key(state, round_keys[round_number])
        state = inverse_mix_columns(state)

    state = inverse_shift_rows(state)
    state = inverse_sub_bytes(state)
    return add_round_key(state, round_keys[0])
