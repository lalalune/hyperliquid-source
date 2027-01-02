"""Registry-independent spot check for the shared-source rule (h) census.

Decodes, from the authenticated node #115 bytes alone, the instructions at the same offsets in two windows
that share one source body (RE-008-alt-vote-trackers alt-decode3, reference 0x17b14f0, member 0x478c440)
and prints the RIP-relative destinations. Equal source bytes with different destinations show that the
shared source does not describe both functions. Static only.

    python3 research/work-items/RE-001-node115-shared-source-rule-h-census/spot.py
"""
import hashlib, sys
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, x86

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections

B = (ROOT / "artifacts/node/115/hl-node").read_bytes()
if not (hashlib.sha256(B).hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
    raise AssertionError()
SECS = [s for s in sections(B) if s["address"]]
PAIRS = [(0x17b14f0, 0x478c440)]
LENGTH = 455
SITES = (143, 222, 336)


def raw(va, n):
    s = [x for x in SECS if x["address"] <= va < x["address"] + x["size"]][0]
    o = s["offset"] + va - s["address"]
    return B[o:o + n]


def targets(start):
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    out = dict()
    for i in md.disasm(raw(start, LENGTH), start):
        for site in SITES:
            if i.address < start + site < i.address + i.size:
                t = None
                if i.mnemonic in ("call", "jmp") and i.operands[0].type == x86.X86_OP_IMM:
                    t = i.operands[0].imm
                for op in i.operands:
                    if op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP:
                        t = i.address + i.size + op.mem.disp
                out[site] = (hex(i.address - start), i.mnemonic, hex(t) if t is not None else None)
    return out


def main():
    differ = 0
    for ref, mem in PAIRS:
        a, b = targets(ref), targets(mem)
        for site in SITES:
            print("+%d ref %s %s -> %s | member %s %s -> %s" % ((site,) + a[site] + b[site]))
            differ += a[site][2] != b[site][2]
    same_text = sum(x == y for x, y in zip(raw(PAIRS[0][0], LENGTH), raw(PAIRS[0][1], LENGTH)))
    print("equal bytes", same_text, "of", LENGTH, "; sites with different destinations", differ, "of", len(SITES))
    if not (differ == len(SITES)):
        raise AssertionError()


if __name__ == "__main__":
    main()
