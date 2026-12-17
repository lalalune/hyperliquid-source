"""Trace the selected pair member and singleton guard for synthetic pair 3."""
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

assert __debug__
image = Path("artifacts/node/115/hl-node").read_bytes()
cs = Cs(CS_ARCH_X86, CS_MODE_64)
cs.detail = True

def ins(va):
    return next(cs.disasm(image[va-4096:va-4096+15], va))

def imm(va):
    op = ins(va).operands[-1]
    assert op.type == 2
    return op.imm

assert imm(0x46aa6f2) == 0x46aa6fe
assert imm(0x46aa704) == 0x46aa5bb
assert ins(0x46aa5bb).mnemonic == "sete"
assert imm(0x46aac36) == 0x46aacf7
tag = imm(0x46aacf7)
entry = 0x7d8c1c + tag * 4
assert 0x7d8c1c + int.from_bytes(image[entry:entry+4], 'little', signed=True) == 0x46f12f1
error = image[0x7de48f:0x7de48f+imm(0x46f1303)].decode()
required = imm(0x46aa6ee)
assert required == imm(0x46aa700)
stride = imm(0x46aa6e2)
field = ins(0x46aa6e9).operands[-1].mem.disp
first = ins(0x46aa6d3).operands[-1].mem.disp
second = first + imm(0x46aa5f5)
for side, offset in enumerate([first, second]):
    asset = imm(0x38e3734) + 30 + side
    for members in [{24: 1, 56: 2}, {24: 2, 56: 1}, {24: 0, 56: 2}]:
        token = members[offset]
        for count in [*range(256), 2**32+1, 2**63, 2**64-1]:
            if count != required:
                print(asset, members[24], members[56], 0x400 + stride*token + field, count, error)
