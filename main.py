FILE = "data.txt"
BASE_BLOCK_SIZE = 16

def form_sbox(preset, key: str) -> list[str]:
    ...

def key_expansion(key: str) -> list[str]:
    ...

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
        result.append([input_block[4*col+row] for col in range(4)])
    
    return result


with open(f"encrypt_{FILE}", "w") as new:
    data = read_blocks(FILE)
    for i in range(len(data)):
        block = data[i]
        state = to_aes(block)
        for j in state:
            print(" ".join(f"{byte:02X}" for byte in j))
    
