"""Decode reverse identity outcomes for a singleton forward pair."""
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

assert __debug__
elf = Path("artifacts/node/115/hl-node").read_bytes()
cs = Cs(CS_ARCH_X86, CS_MODE_64)
cs.detail = True


def ins(va):
    return next(cs.disasm(elf[va-4096:va-4096+15], va))


def imm(va):
    op = ins(va).operands[-1]
    assert op.type == 2
    return op.imm


assert imm(0x3c087e3) == 0x3c08855
assert imm(0x3c08849) == 0x3c088b7
assert imm(0x3c0884f) == 0x3c088aa
assert imm(0x3c088b0) == 0x3c088d1
assert imm(0x3c088d4) == 0x3c088ba
assert ins(0x3c08851).mnemonic == 'xor'
assert imm(0x46aac81) == 0x46aacc0
assert imm(0x46aacc3) == 0x46aacf7
assert imm(0x46aacf7) == 0x195
error = elf[0x7de48f:0x7de48f+imm(0x46f1303)].decode()
base, factor = imm(0x46aacb2), imm(0x46aac83)
first, second = [ins(x).operands[0].mem.disp for x in (0x3c0884b, 0x3c088ac)]
for key in (0, 3, 419496729):
    for side in (0, 1):
        asset = base + factor * key + side
        for a, b in ((1, 2), (2, 1), (1, 1)):
            row = {24: a, 56: b}
            for stored in (*range(32), 2**64-1):
                for reverse in (stored, 1, 2):
                    for pair in (key, key+1):
                        if reverse != stored:
                            code = imm(0x3c08855)
                        elif pair != key:
                            code = imm(0x3c088ba)
                        elif row[first] == stored:
                            code = 0
                        elif row[second] == stored:
                            code = imm(0x3c088aa)
                        else:
                            code = imm(0x3c088ba)
                        # Selected singleton always points to spot zero.
                        identity = 0 if code >= imm(0x46aac7d) else base + factor * pair + code
                        if identity != asset:
                            print(asset, a, b, stored, reverse, pair, error)
