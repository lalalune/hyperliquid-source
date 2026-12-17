from blake3 import blake3

def digest(data):
    return blake3(data).digest()

root = digest(bytes.fromhex("91923ad942") + b"0x" + b"0c"*32)
linked = digest(digest(bytes.fromhex("92250c")) + root)
for name, value in [('ROOT', root), ('LINKED', linked)]:
    print(f"const {name}: [u8; 32] = {list(value)};")
