"""Static 0x0808 pair misses. The synthetic map has keys outside the u32 encoding."""
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

assert __debug__
image = Path("artifacts/node/115/hl-node").read_bytes()
cs = Cs(CS_ARCH_X86, CS_MODE_64)
cs.detail = True

def imm(va):
    ins = next(cs.disasm(image[va-4096:va-4096+15], va))
    op = ins.operands[-1]
    assert op.type == 2
    return op.imm

assert {imm(pc) for pc in (0x46aa609, 0x46aa623, 0x46aa67b)} == {0x46aa709}
assert imm(0x46aac36) == 0x46aacf7
tag = imm(0x46aacf7)
table = 0x7d8c1c
entry = table + tag * 4
assert table + int.from_bytes(image[entry:entry+4], 'little', signed=True) == 0x46f12f1
error = image[0x7de48f:0x7de48f+imm(0x46f1303)].decode()
base = imm(0x38e3734)
mul = imm(0x38e3746)
shift = imm(0x38e374f)
limit = imm(0x38e375a)
for asset in [*range(base, base+10000), *range(2**32-10000, 2**32)]:
    x = asset - base
    key = x * mul >> shift
    if x - 10 * key < limit:
        assert key < 2**63
        print(asset, error)
