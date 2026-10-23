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
    

def key_expansion(key: str) -> list[str]:
    global Rcon

def read_blocks(filename, block_size:int=BASE_BLOCK_SIZE):
    result = []
    with open(filename, "rb") as initial:
        while block := initial.read(block_size):
            result.append(block)
    return result

def pad_data(input_block: bytes, block_size:int=BASE_BLOCK_SIZE):
    # print(input_block)
    p_len = block_size - len(input_block) % block_size
    return input_block + bytes([p_len]) * p_len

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


SBOX = make_sbox()

INV_SBOX = [0] * 256
for i, value in enumerate(SBOX):
    INV_SBOX[value] = i


with open(f"encrypt_{FILE}", "r") as new:
    data = read_blocks(FILE)
    for i in range(len(data)):
        _block = data[i]
        state = to_aes(_block)
        s_bytes = sub_bytes(state, sbox)
        print(s_bytes)
        s_rows = shift_rows(state)