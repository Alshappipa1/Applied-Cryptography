"""
===============================================================================
Project:     AES-128 Encryption & Decryption in Python
File:        aes.py
Author:      Adel Alshappip
Date:        December 2026
===============================================================================
"""

from functions import * 

# Inputs
message = "ADEL ALSHAPPIP"
key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")

message_bytes = message.encode("utf-8")
plaintext = message_bytes[:16].ljust(16, b"\x00")

print("Original length:", len(message_bytes))
print("AES block length:", len(plaintext))
print("Plaintext bytes:", plaintext.hex(" "))


print_state("Plaintext", plaintext)
print_state("Original key", key)

# Initial round
state = add_round_key(plaintext, key)
print_state("Initial round | After AddRoundKey", state)

# Round 1
state = sub_bytes(state)
print_state("Round 1 | After SubBytes", state)

state = shift_rows(state)
print_state("Round 1 | After ShiftRows", state)

state = mix_columns(state)
print_state("Round 1 | After MixColumns", state)

round_one_key = make_next_round_key(key, 1)
print_state("Round 1 key", round_one_key)



state = add_round_key(state, round_one_key)
print_state("Round 1 | After AddRoundKey", state)


round_key = round_one_key

# range(2, 11) gives rounds 2 through 10.
for round_number in range(2, 11):
    print(f"\n========== ROUND {round_number} ==========")

    state = sub_bytes(state)
    print_state(f"Round {round_number} | After SubBytes", state)

    state = shift_rows(state)
    print_state(f"Round {round_number} | After ShiftRows", state)

    if round_number < 10:
        state = mix_columns(state)
        print_state(f"Round {round_number} | After MixColumns", state)

    round_key = make_next_round_key(round_key, round_number)
    print_state(f"Round {round_number} | Round key", round_key)

    state = add_round_key(state, round_key)
    print_state(f"Round {round_number} | After AddRoundKey", state)

ciphertext = state
print("\nCiphertext:", ciphertext.hex(" "))

recovered = decrypt_block(ciphertext, key)
assert recovered == plaintext, "Decryption did not recover the original bytes."
print("Decrypted message:", recovered.decode("utf-8"))
print("PASS: Decryption recovered the original message.")

