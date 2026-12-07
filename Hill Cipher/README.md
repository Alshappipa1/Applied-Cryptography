
# ==========================================
# Hill Cipher - Educational Implementation
# ==========================================

MOD = 26

message = "ADEL ALSHAPPIP"

key = [
    [3, 3],
    [2, 5]
]

# ==========================================
# 1. Modular inverse of an integer
# ==========================================

def modular_inverse(number, mod):

    for i in range(1, mod):

        if (number * i) % mod == 1:
            return i

    raise ValueError("Modular inverse does not exist")

# ==========================================
# 2. Calculate inverse of the key matrix
# ==========================================

def inverse_matrix(key):

    a = key[0][0]
    b = key[0][1]
    c = key[1][0]
    d = key[1][1]

    determinant = (a * d) - (b * c)

    print("Determinant:", determinant)

    det_inverse = modular_inverse(determinant, MOD)

    print("Determinant inverse:", det_inverse)

    adjugate = [
        [d, -b],
        [-c, a]
    ]

    print("Adjugate matrix:", adjugate)

    inverse = [
        [
            (det_inverse * d) % MOD,
            (det_inverse * -b) % MOD
        ],
        [
            (det_inverse * -c) % MOD,
            (det_inverse * a) % MOD
        ]
    ]

    return inverse

# ==========================================
# 3. Matrix multiplication
# ==========================================

def matrix_multiply(matrix, vector):

    x = (
        matrix[0][0] * vector[0]
        + matrix[0][1] * vector[1]
    )

    y = (
        matrix[1][0] * vector[0]
        + matrix[1][1] * vector[1]
    )

    result = [x % MOD, y % MOD]

    print(
        f"{vector} -> [{x}, {y}] "
        f"mod 26 -> {result}"
    )

    return result

# ==========================================
# 4. Encryption
# ==========================================

def encrypt(plaintext, key):

    plaintext = plaintext.upper()

    # Keep only English alphabet characters
    plaintext = "".join(
        char for char in plaintext
        if "A" <= char <= "Z"
    )

    # Padding for odd-length messages
    if len(plaintext) % 2 != 0:
        plaintext += "X"

    ciphertext = ""

    for i in range(0, len(plaintext), 2):

        block = plaintext[i:i + 2]

        vector = [
            ord(block[0]) - ord("A"),
            ord(block[1]) - ord("A")
        ]

        print("\nPlaintext block:", block)

        result = matrix_multiply(key, vector)

        encrypted_block = "".join(
            chr(value + ord("A"))
            for value in result
        )

        print("Encrypted block:", encrypted_block)

        ciphertext += encrypted_block

    return ciphertext

# ==========================================
# 5. Decryption
# ==========================================

def decrypt(ciphertext, inverse_key):

    plaintext = ""

    for i in range(0, len(ciphertext), 2):

        block = ciphertext[i:i + 2]

        vector = [
            ord(block[0]) - ord("A"),
            ord(block[1]) - ord("A")
        ]

        print("\nCiphertext block:", block)

        result = matrix_multiply(inverse_key, vector)

        decrypted_block = "".join(
            chr(value + ord("A"))
            for value in result
        )

        print("Decrypted block:", decrypted_block)

        plaintext += decrypted_block

    return plaintext

# ==========================================
# 6. Print inputs
# ==========================================

print("========== HILL CIPHER INPUTS ==========")

print("Message:", message)
print("Modulus:", MOD)

print("\nSecret key matrix:")

for row in key:
    print(row)

# ==========================================
# 7. Generate inverse key
# ==========================================

print("\n========== KEY INVERSE ==========")

inverse_key = inverse_matrix(key)

print("\nInverse key matrix:")

for row in inverse_key:
    print(row)

# ==========================================
# 8. Perform encryption
# ==========================================

print("\n========== ENCRYPTION ==========")

ciphertext = encrypt(message, key)

print("\nCiphertext:", ciphertext)

# ==========================================
# 9. Perform decryption
# ==========================================

print("\n========== DECRYPTION ==========")

recovered = decrypt(ciphertext, inverse_key)

print("\nRecovered plaintext:", recovered)

# ==========================================
# 10. Verification
# ==========================================

expected = "".join(
    char for char in message.upper()
    if "A" <= char <= "Z"
)

if len(expected) % 2 != 0:
    expected += "X"

assert recovered == expected

print("\n========== FINAL RESULTS ==========")

print("Original message: ", message)
print("Ciphertext:       ", ciphertext)
print("Recovered message:", recovered)
print("Verification:      PASSED")
