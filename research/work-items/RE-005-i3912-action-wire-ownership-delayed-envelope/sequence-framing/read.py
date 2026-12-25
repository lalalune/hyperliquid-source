"""Static node #115 delayed sequence evidence. Run from the repository root."""
from hashlib import sha256
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check import Image, DIGEST

data = Path("artifacts/node/115/hl-node").read_bytes()
assert sha256(data).hexdigest() == DIGEST
print("RE-005 #115", DIGEST)
elf = Image(data)
for start in (0x2675fd0, 0x1f5ab90, 0x1dbe700, 0x1d77cf0):
    end = elf.fdes[start]
    body = elf.read(start, end-start)
    print("FDE", hex(start), hex(end), sha256(body).hexdigest())
    for i in elf.md.disasm(body, start):
        if start == 0x2675fd0 and i.address != 0x2676091:
            continue
        if start == 0x1f5ab90 and not any(lo <= i.address < hi for lo, hi in [
            (0x1f5ac21,0x1f5ac33),(0x1f5b38b,0x1f5b423),(0x1f5b46f,0x1f5b4bd),
            (0x1f5b54f,0x1f5b562),(0x1f5b604,0x1f5b64a),(0x1f5b842,0x1f5b85d),
            (0x1f5b90b,0x1f5bad1),(0x1f5bbc0,0x1f5bbc5),(0x1f5bc77,0x1f5bc97),
            (0x1f5bf30,0x1f5bf48)]):
            continue
        print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
