
import secrets

# ==========================================
# 1. Define inputs
# ==========================================

message = "ADEL ALSHAPPIP"

plaintext = message.encode("utf-8")

# Generate a fresh random key
key = secrets.token_bytes(len(plaintext))

# ==========================================
# 2. Print inputs
# ==========================================

print("========== ONE-TIME PAD INPUTS ==========")

print("Message:       ", message)
print("Message size:  ", len(plaintext), "bytes")
print("Plaintext hex: ", plaintext.hex(" "))
print("Secret key:    ", key.hex(" "))
print("Key size:      ", len(key), "bytes")

# ==========================================
# 3. Encryption
# ==========================================

def encrypt(plaintext, key):

    if len(plaintext) != len(key):
        raise ValueError("Key and plaintext must have equal lengths")

    ciphertext = bytearray()

    for i in range(len(plaintext)):

        p = plaintext[i]
        k = key[i]

        # XOR operation
        c = p ^ k

        ciphertext.append(c)

        print(
            f"Byte {i + 1:02d}: "
            f"{p:08b} XOR {k:08b} = {c:08b}"
        )

    return bytes(ciphertext)

# ==========================================
# 4. Decryption
# ==========================================

def decrypt(ciphertext, key):

    if len(ciphertext) != len(key):
        raise ValueError("Key and ciphertext must have equal lengths")

    plaintext = bytearray()

    for i in range(len(ciphertext)):

        c = ciphertext[i]
        k = key[i]

        # XOR operation
        p = c ^ k

        plaintext.append(p)

        print(
            f"Byte {i + 1:02d}: "
            f"{c:08b} XOR {k:08b} = {p:08b}"
        )

    return bytes(plaintext)

# ==========================================
# 5. Perform encryption
# ==========================================

print("\n========== ENCRYPTION ==========")

ciphertext = encrypt(plaintext, key)

print("\nCiphertext:", ciphertext.hex(" "))

# ==========================================
# 6. Perform decryption
# ==========================================

print("\n========== DECRYPTION ==========")

recovered = decrypt(ciphertext, key)

print("\nRecovered plaintext:", recovered.decode())

# ==========================================
# 7. Verification
# ==========================================

assert recovered == plaintext

print("\n========== FINAL RESULTS ==========")

print("Original message: ", message)
print("Secret key:       ", key.hex(" "))
print("Ciphertext:       ", ciphertext.hex(" "))
print("Recovered message:", recovered.decode())
print("Verification:      PASSED")
