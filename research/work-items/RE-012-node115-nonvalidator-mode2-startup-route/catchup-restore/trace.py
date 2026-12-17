"""Recheck the stream lane and worker/join edges in the startup poll."""
import hashlib
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import verify as v

data = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(data).hexdigest() == v.DIGEST
print(v.DIGEST, v.capstone.__version__)
elf = v.Elf(data)
_, fdes, _ = v.fde_extents(data)
ends = {f["start"]: f["end"] for f in fdes}
code = {}
for start in (0x2af45f0, 0x2ad7140, 0x2d46f90, 0x56467d0, 0x2ab9750):
    end = ends[start]
    print("FDE", hex(start), hex(end), "file", hex(elf.off(start)),
          hashlib.sha256(elf.read(start, end-start)).hexdigest())
    code.update(v.decode(elf, start, end))

for lo, hi in [(0x2af4d07,0x2af4d0c), (0x2ad7ff7,0x2ad7ffc),
               (0x2ad8648,0x2ad86b9), (0x2ad8dd8,0x2ad8dfc),
               (0x2ad8eda,0x2ad8fd0), (0x2ad90ee,0x2ad9130),
               (0x2ad9366,0x2ad93fc), (0x2ad94e0,0x2ad9504),
               (0x2ad9e81,0x2ad9ecf), (0x2ad9fcc,0x2ad9fe3),
               (0x2ada4ad,0x2ada4c3), (0x5646ba8,0x5646bbd)]:
    for pc, i in code.items():
        if lo <= pc < hi:
            print(hex(pc), i.bytes.hex(), i.mnemonic, i.op_str)

for pc, dest in [(0x2af4d07,0x2ad7140), (0x2ad7ff7,0x2b67e50),
                 (0x2ad8f28,0x2d46f90), (0x2ad8fcb,0x25d3e50),
                 (0x2ad9e93,0x25d3e50), (0x2ada4be,0x2ab9750)]:
    assert code[pc].mnemonic == "call" and code[pc].operands[0].imm == dest
for pc, dest in [(0x2ad8690,("import","memcpy")), (0x2ad9fcc,("relative",0x56467d0))]:
    i = code[pc]
    slot = v.rip_target(i, i.operands[0])
    print(hex(pc), hex(slot), elf.slot(slot))
    assert elf.slot(slot) == dest

def lanes(c):
    def disp(pc, index=1):
        return c[pc].operands[index].mem.disp
    def same(store, load):
        return disp(store,0) == disp(load)
    return (disp(0x2ad867f) == disp(0x2ad8f80) == disp(0x2ada4ad)
            and c[0x2ad8686].operands[1].imm == 152
            and same(0x2ad8faf,0x2ad90ee) and same(0x2ad9129,0x2ad9366)
            and same(0x2ad8679,0x2ad9ec1) and same(0x2ad86b2,0x2ad8f6a)
            and same(0x2ad86b2,0x2ad9eba) and same(0x2ad8f4e,0x2ad9eae)
            and same(0x2ad869d,0x2ad8eda)
            and c[0x2ad93bc].operands[1].imm == c[0x2ad93e7].operands[1].imm == 4000000
            and all(c[pc].mnemonic == "je" for pc in (0x2ad8df6,0x2ad9fdd)))

assert lanes(code)
for pc in (0x2ad867f,0x2ad8686,0x2ad8faf,0x2ad9366,0x2ad9ec1,0x2ad9eba,
           0x2ad9eae,0x2ad8eda,0x2ad93e7,0x2ad8df6,0x2ad9fdd):
    i = code[pc]
    raw = bytearray(i.bytes)
    raw[1 if i.mnemonic == "je" else i.disp_offset or i.imm_offset] ^= 1
    altered = next(v.MD.disasm(bytes(raw),pc))
    assert not lanes({**code, pc:altered})
    print("rejected",hex(pc),raw.hex(),altered.mnemonic,altered.op_str)
