import random

FILE = "data.txt"

BASE_BLOCK_SIZE = 16

Rcon = [0x01]  # Первый элемент
for i in range(1, 14):
    next_value = (Rcon[i-1] * 2) & 0xFF
    Rcon.append(next_value)
# KEY = input("password: ")

# MODE = 1 # 0 - encrypt; 1 - decrypt
# if MODE == 0:
#     with open(f"encrypt_{FILE}", "w") as new:
#         AES = AES.new(KEY, AES.MODE_EAX)
#         with open(f"{FILE}", "rb") as initial:
#             data = initial.read()
#             ciphertext = AES.encrypt(data)
#             nonce = AES.nonce
#             print("Nonce:", nonce)
#             new.write(str(ciphertext))
# else:
#     with open(f"decrypt_{FILE}", "w") as new:
#         AES = AES.new(KEY, AES.MODE_EAX)
#         with open(f"encrypt_{FILE}", "rb") as initial:
#             data = initial.read()
#             decrypted = AES.decrypt(data)
#             nonce = AES.nonce
#             print("Nonce:", nonce)
#             new.write(str(decrypted))\

def aes_multiply(p, q):
    res = 0
    irreducible = 0x1B
    for _ in range(8):
        if q & 0x01:
            res ^= p
        high_bit = (p & 0x80) != 0
        p <<= 1
        if high_bit:
            p ^= irreducible
        q >>= 1

        # Ограничиваем p одним байтом после сдвига/XOR
        p &= 0xFF

    return res & 0xFF

# def form_sbox(random_seed: int | None = None) -> list[str]:
#     rnd = random.Random(random_seed)
#     result = []
#     temp = []
#     for x in range(16):
#         for y in range(16):
#             num = str(hex(x)[2:]) + str(hex(y)[2:])
#             temp.append(num)
#     rnd.shuffle(temp)
#     for x in range(0, len(temp), 16):
#         result.append(temp[x:x + 16])
#     return result

def sub_bytes(block: list[list[int]], s_box: list[int]) -> list[list[int]]:
    return [
        [s_box[block[row][col]] for col in range(4)]
        for row in range(4)
    ]


def inv_sub_bytes(input_state: list[list[int]]) -> list[list[int]]:
    return sub_bytes(input_state, INV_SBOX)

def rot_bytes(block: list[int], shift: int) -> list[int]:
    shift %= len(block)
    return block[shift:] + block[:shift]


def shift_rows(input_state: list[list[int]]) -> list[list[int]]:
    return [
        rot_bytes(input_state[row], row)
        for row in range(4)
    ]


def inv_shift_rows(input_state: list[list[int]]) -> list[list[int]]:
    return [
        rot_bytes(input_state[row], -row)
        for row in range(4)
    ]


def mix_columns(input_state: list[list[int]]) -> list[list[int]]:
    result = [[0] * 4 for _ in range(4)]

    for col in range(4):
        a0, a1, a2, a3 = (
            input_state[row][col] for row in range(4)
        )

        result[0][col] = (
                aes_multiply(a0, 2)
                ^ aes_multiply(a1, 3)
                ^ a2 ^ a3
        )

        result[1][col] = (
                a0
                ^ aes_multiply(a1, 2)
                ^ aes_multiply(a2, 3)
                ^ a3
        )

        result[2][col] = (
                a0 ^ a1
                ^ aes_multiply(a2, 2)
                ^ aes_multiply(a3, 3)
        )

        result[3][col] = (
                aes_multiply(a0, 3)
                ^ a1 ^ a2
                ^ aes_multiply(a3, 2)
        )

    return result


def inv_mix_columns(input_state: list[list[int]]) -> list[list[int]]:
    result = [[0] * 4 for _ in range(4)]

    for col in range(4):
        a0, a1, a2, a3 = (
            input_state[row][col] for row in range(4)
        )

        result[0][col] = (
                aes_multiply(a0, 0x0E)
                ^ aes_multiply(a1, 0x0B)
                ^ aes_multiply(a2, 0x0D)
                ^ aes_multiply(a3, 0x09)
        )

        result[1][col] = (
                aes_multiply(a0, 0x09)
                ^ aes_multiply(a1, 0x0E)
                ^ aes_multiply(a2, 0x0B)
                ^ aes_multiply(a3, 0x0D)
        )

        result[2][col] = (
                aes_multiply(a0, 0x0D)
                ^ aes_multiply(a1, 0x09)
                ^ aes_multiply(a2, 0x0E)
                ^ aes_multiply(a3, 0x0B)
        )

        result[3][col] = (
                aes_multiply(a0, 0x0B)
                ^ aes_multiply(a1, 0x0D)
                ^ aes_multiply(a2, 0x09)
                ^ aes_multiply(a3, 0x0E)
        )

    return result


def key_expansion(key: bytes) -> list[bytes]:
    if len(key) != 32:
        raise ValueError("Длина должна быть 256")

    nk = 8
    nb = 4
    nr = 14

    # Первые восемь слов — исходный ключ.
    words = [
        list(key[i:i + 4])
        for i in range(0, len(key), 4)
    ]

    rcon = 1

    for i in range(nk, nb * (nr + 1)):
        temp = words[i - 1][:]

        if i % nk == 0:
            # RotWord
            temp = temp[1:] + temp[:1]

            # SubWord
            temp = [SBOX[b] for b in temp]

            # Rcon применяется только к первому байту.
            temp[0] ^= rcon
            rcon = aes_multiply(rcon, 2)

        elif i % nk == 4:
            # Дополнительный SubWord для AES-256.
            temp = [SBOX[b] for b in temp]

        words.append([
            words[i - nk][j] ^ temp[j]
            for j in range(4)
        ])

    # 60 слов группируются в 15 раундовых ключей.
    return [
        bytes(
            byte
            for word in words[round_index * 4:round_index * 4 + 4]
            for byte in word
        )
        for round_index in range(nr + 1)
    ]

def read_blocks(filename, block_size:int=BASE_BLOCK_SIZE):
    result = []
    with open(filename, "rb") as initial:
        while block := initial.read(block_size):
            result.append(block)
    return result


def pad_data(
        input_block: bytes,
        block_size: int = BASE_BLOCK_SIZE
) -> bytes:
    pad_len = block_size - len(input_block) % block_size
    return input_block + bytes([pad_len]) * pad_len


def unpad_data(
        data: bytes,
        block_size: int = BASE_BLOCK_SIZE
) -> bytes:
    if not data or len(data) % block_size != 0:
        raise ValueError("Некорректная длина данных")

    pad_len = data[-1]

    if not 1 <= pad_len <= block_size:
        raise ValueError("Некорректное дополнение")

    if data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("Некорректное дополнение")

    return data[:-pad_len]


def to_aes(input_block: bytes) -> list[list[int]]:
    return [
        [input_block[4 * col + row] for col in range(4)]
        for row in range(4)
    ]


def from_aes(input_state: list[list[int]]) -> bytes:
    return bytes(
        input_state[row][col]
        for col in range(4)
        for row in range(4)
    )


def gf_power(a: int, power: int) -> int:
    result = 1

    while power:
        if power & 1:
            result = aes_multiply(result, a)

        a = aes_multiply(a, a)
        power >>= 1

    return result


def rotate_byte(value: int, shift: int) -> int:
    return (
            (value << shift) |
            (value >> (8 - shift))
    ) & 0xFF


def make_sbox() -> list[int]:
    result = []

    for v in range(256):
        inverse = gf_power(v, 254) if v else 0

        transformed = (
                inverse
                ^ rotate_byte(inverse, 1)
                ^ rotate_byte(inverse, 2)
                ^ rotate_byte(inverse, 3)
                ^ rotate_byte(inverse, 4)
                ^ 0x63
        )

        result.append(transformed)

    return result


def add_round_key(
        input_state: list[list[int]],
        round_key: bytes
) -> list[list[int]]:
    result = [row[:] for row in input_state]

    for row in range(4):
        for col in range(4):
            result[row][col] ^= round_key[4 * col + row]

    return result


SBOX = make_sbox()

INV_SBOX = [0] * 256
for i, value in enumerate(SBOX):
    INV_SBOX[value] = i


test_key = bytes(range(32))
round_keys = key_expansion(test_key)

assert len(round_keys) == 15
assert all(len(k) == 16 for k in round_keys)

print(test_key)
print(round_keys)

def aes_encrypt_block(
        block: bytes,
        round_keys: list[bytes]
) -> bytes:
    if len(block) != 16:
        raise ValueError("Размер блока должен быть 16 байт")

    state = to_aes(block)

    # Начальный раунд.
    state = add_round_key(state, round_keys[0])

    # Раунды 1–13.
    for rnd in range(1, 14):
        state = sub_bytes(state, SBOX)
        state = shift_rows(state)
        state = mix_columns(state)
        state = add_round_key(state, round_keys[rnd])

    # Раунд 14 — без MixColumns.
    state = sub_bytes(state, SBOX)
    state = shift_rows(state)
    state = add_round_key(state, round_keys[14])

    return from_aes(state)


def aes_decrypt_block(
        block: bytes,
        round_keys: list[bytes]
) -> bytes:
    if len(block) != 16:
        raise ValueError("Размер блока должен быть 16 байт")

    state = to_aes(block)

    state = add_round_key(state, round_keys[14])

    for rnd in range(13, 0, -1):
        state = inv_shift_rows(state)
        state = inv_sub_bytes(state)
        state = add_round_key(state, round_keys[rnd])
        state = inv_mix_columns(state)

    state = inv_shift_rows(state)
    state = inv_sub_bytes(state)
    state = add_round_key(state, round_keys[0])

    return from_aes(state)


def aes_encrypt(data: bytes, key: bytes) -> bytes:
    round_keys = key_expansion(key)
    padded = pad_data(data)

    return b"".join(
        aes_encrypt_block(padded[i:i + 16], round_keys)
        for i in range(0, len(padded), 16)
    )


def aes_decrypt(ciphertext: bytes, key: bytes) -> bytes:
    if not ciphertext or len(ciphertext) % 16 != 0:
        raise ValueError("Некорректная длина шифротекста")

    round_keys = key_expansion(key)

    decrypted = b"".join(
        aes_decrypt_block(ciphertext[i:i + 16], round_keys)
        for i in range(0, len(ciphertext), 16)
    )

    return unpad_data(decrypted)


def encrypt_file(filename: str, key: bytes) -> None:
    with open(filename, "rb") as f:
        data = f.read()

    ciphertext = aes_encrypt(data, key)

    with open(f"encrypt_{filename}", "wb") as f:
        f.write(ciphertext)


def decrypt_file(filename: str, key: bytes) -> None:
    with open(f"encrypt_{filename}", "rb") as f:
        ciphertext = f.read()

    plaintext = aes_decrypt(ciphertext, key)

    with open(f"decrypt_{filename}", "wb") as f:
        f.write(plaintext)

key = bytes(range(32))

print(key)
encrypt_file(FILE, key)
decrypt_file(FILE, key)
