import random

FILE = "data.txt"
BASE_BLOCK_SIZE = 16

Rcon = [0x8d]  # Первый элемент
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
#             new.write(str(decrypted))

def form_sbox(random_seed: int | None = None) -> list[str]:
    rnd = random.Random(random_seed)
    result = []
    temp = []
    for x in range(16):
        for y in range(16):
            num = str(hex(x)[2:]) + str(hex(y)[2:])
            temp.append(num)
    rnd.shuffle(temp)
    for x in range(0, len(temp), 16):
        result.append(temp[x:x + 16])
    return result

def sub_bytes(block: list[list[str]], s_box: list[list[str]]) -> list[list[str]]:
    result_block = []
    for o in range(4):
        result_block.append([])
        for p in range(4):
            n = int(block[p][o][0], 16)
            m = int(block[p][o][1], 16)
            result_block[o].append(s_box[n][m])

    return result_block

def rot_bytes(block: list[str], l):
    return block[l:] + block[:l]

def shift_rows(block: list[list[str]]) -> list[list[str]]:
    result = []
    for k in range(4):
        result.append(rot_bytes(block[k], k))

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

def to_aes(input_block: bytes, block_size:int=BASE_BLOCK_SIZE):
    print(input_block)
    if len(input_block) % block_size != 0:
        input_block = pad_data(input_block)

    result = []

    for row in range(4):
        result.append([hex(input_block[4*col+row])[2:].zfill(2) for col in range(4)])

    return result

sbox = form_sbox(1)
for i in range(16):
    print(sbox[i])

# for i in range(16):
#     for j in range(16):
#         print(int(sbox[i][j], 16))

with open(f"encrypt_{FILE}", "w") as new:
    data = read_blocks(FILE)
    for i in range(len(data)):
        _block = data[i]
        state = to_aes(_block)
        s_bytes = sub_bytes(state, sbox)
        s_rows = shift_rows(state)
        # for j in state:
        #     print(j)
        #     # print(" ".join(f"{byte:02X}" for byte in j))
        #
        # for j in hoho:
        #     print(j)
