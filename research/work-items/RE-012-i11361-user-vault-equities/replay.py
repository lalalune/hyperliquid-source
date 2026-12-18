"""RE-012 #11361. Trace the node #115 userVaultEquities response."""
from hashlib import sha256
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def require(ok, label):
    if not ok:
        raise ValueError(label)


blob = (ROOT / "artifacts/node/115/hl-node").read_bytes()
require(sha256(blob).hexdigest() == SHA, "wrong node")
elf = sections(blob)
by_name = {s["name"]: s for s in elf}
bounds = {r["start"]: r["end"] for r in eh_frame_records(blob, elf)[1]}
report = [f"Linux x86-64 node #115 {SHA}"]


def read(section, va=None, length=None):
    sec = by_name[section]
    off = 0 if va is None else va - sec["address"]
    length = sec["size"] if length is None else length
    require(0 <= off <= off + length <= sec["size"], section)
    start = sec["offset"] + off
    return blob[start:start + length]


rel = {va: (kind, add) for va, kind, add in struct.iter_unpack("<QQq", read(".rela.dyn"))}


def dispatch(table, index, expected):
    delta, = struct.unpack("<i", read(".rodata", table + 4 * index, 4))
    require(table + delta == expected, "dispatch target")
    report.append(f"{table:#x}[{index}] -> {expected:#x}")


dispatch(0x600060, 15, 0x29760d0)
dispatch(0x642598, 18 - 2, 0x2f00e03)
for slot, target in [(0x64e5070, 0x44ab020), (0x64e6e90, 0x44acdc0),
                     (0x64e6d20, 0x3beb980), (0x64e6498, 0x369a210),
                     (0x64e0f70, 0x15ed960), (0x64e0f78, 0x162a9a0),
                     (0x64e0aa0, 0x16290d0)]:
    require(rel[slot] == (8, target), "RELATIVE")
    report.append(f"{slot:#x} RELATIVE -> {target:#x}")

for va, literal in [(0x92936d, b"cls"), (0x929370, b"scl"), (0x929382, b"blp"),
                    (0x641cc1, b"vaultAddress"), (0x641db0, b"equity"),
                    (0x641d57, b"lockedUntilTimestamp"),
                    (0x459348, bytes(8)), (0x4599a0, struct.pack("<d", 1e6)),
                    (0x4679d0, struct.pack("<III", 0x7fffd6de, 86399, 999999999))]:
    require(read(".rodata", va, len(literal)) == literal, "field or constant")
    report.append(f"{va:#x} {literal.hex()}")

# FDE start followed by selected instruction ranges, inclusive.
sites = """
2a49ce0 2a49e1f-2a49e26 2a49f51-2a49f58 2a4a026-2a4a0a4 2a4a27b-2a4a2f9
2350ba0 2350bb1-2350bbd 2350be0-2350c76 2350d60-2350ddc 2350e44-2350e87
29debe0 29debf1-29ded7c
5481900 5481a90-5481a97 5481aae 5481ae0-5481ae7 5481afe 5481beb-5481bf8
5674790 56747ad-56747bc
44ab020 44ab039-44ab050 44ab0a9-44ab0b1 44ab0d5-44ab0d9 44ab107-44ab170 44ab3e7-44ab46a
44a9430 44a9444-44a94ca 44a9507 44a9511 44a9538 44a9558 44a9573-44a95bf 44a95da-44a95ef 44a965d-44a96c4
3beb980 3beba23 3beba7e-3beba83 3bebad1-3bebad6 3bebb05-3bebb0d 3bebc2f-3bebc3e 3bebd04-3bebd0d
44acdc0 44aceb2 44acf02-44acf48 44acf75 44acfe1-44ad016
2f00c30 2f00e03-2f00e12
2ef8d60 2ef8db1 2ef9048
2ead5a0 2ead5c7-2ead5f7 2ead615-2ead62b 2ead665
2ed8510 2ed8530-2ed85ae 2ed85dd
2ebf720 2ebf7be-2ebf7cc
2eac1f0 2eac1fe-2eac220 2eac247 2eac281 2eac2ab 2eac2ba
"""
ops = {}
decoder = Cs(CS_ARCH_X86, CS_MODE_64)
decoder.detail = True
for line in sites.strip().splitlines():
    base, *spans = line.split()
    start = int(base, 16)
    end = bounds[start]
    code = read(".text", start, end - start)
    insns = {i.address: i for i in decoder.disasm(code, start)}
    require(sum(i.size for i in insns.values()) == len(code), "short decode")
    report.append(f"FDE {start:#x}..{end:#x} {sha256(code).hexdigest()}")
    selected = []
    for span in spans:
        lo, *rest = [int(x, 16) for x in span.split("-")]
        hi = rest[0] if rest else lo
        require(lo in insns and hi in insns and lo <= hi, f"instruction bounds {span}")
        selected.extend(a for a in insns if lo <= a <= hi)
    for va in selected:
        insn = insns[va]
        ops[va] = insn
        dest = ""
        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                dest = f" -> {va + insn.size + op.mem.disp:#x}"
            if insn.mnemonic == "call" and op.type == X86_OP_IMM:
                require(op.imm in bounds, f"no FDE for direct call at {va:#x}")
        report.append(f"{va:#x} {insn.bytes.hex()} {insn.mnemonic} {insn.op_str}{dest}".rstrip())


def check_equities(code):
    def imm(va):
        arg = code[va].operands[-1]
        require(arg.type == X86_OP_IMM, f"immediate at {va:#x}")
        return arg.imm

    def disp(va):
        arg, = [op for op in code[va].operands if op.type == X86_OP_MEM]
        return arg.mem.disp

    def rip(va):
        return va + code[va].size + disp(va)

    def edge(va, mnemonic, dst):
        require(code[va].mnemonic == mnemonic and imm(va) == dst, f"edge at {va:#x}")

    # Both guarded reads and both passes through the filter.
    require(disp(0x2a49e26) == disp(0x2a49f58) == 0x1588, "vault table")
    for va in (0x2a4a0a4, 0x2a4a2f9):
        edge(va, "call", 0x2350ba0)
    require(imm(0x2a4a026) == imm(0x2a4a27b) == disp(0x2350c0d) == disp(0x2350d95) == 208
            and disp(0x2350c17) == disp(0x2350da1) == 24, "deque rows")
    for va in (0x2350c33, 0x2350db3):
        edge(va, "call", 0x2390bf0)
    for va in (0x2350c49, 0x2350dcd):
        edge(va, "call", 0x29debe0)
    edge(0x2350c53, "je", 0x2350be0)
    edge(0x2350dda, "je", 0x2350d60)
    require(imm(0x2350c76) == 0 and disp(0x2350e87) == 16, "output count")
    require(rip(0x5481a90) == 0x92936d and rip(0x5481ae0) == 0x929370 and
            rip(0x56747ad) == 0x929382 and
            disp(0x5481aae) + 8 == disp(0x29dec24) == disp(0x29dec0c) - 8 and
            disp(0x5481afe) == disp(0x29dec3d) == 0x80 and
            disp(0x5481beb) == imm(0x29dec45) == 0x670, "cls scl blp inputs")
    edge(0x5481bf8, "call", 0x5674790)
    edge(0x29dec15, "je", 0x29ded94)
    require(rip(0x29dec66) == 0x64e5070 and rip(0x29decab) == 0x64e6e90, "two helpers")
    edge(0x29dec72, "je", 0x29ded7c)
    require(disp(0x44ab039) == 80 and disp(0x44ab155) == 140 and
            disp(0x44ab14b) == 0 and imm(0x44ab16c) == 2, "follower share and vault")
    edge(0x44ab10e, "call", 0x45578e0)
    edge(0x44ab115, "jne", 0x44ab13f)
    edge(0x44ab164, "call", 0x44a9430)
    edge(0x44ab170, "jne", 0x44ab3e7)
    require(disp(0x44a9456) == 0x60 and rip(0x44a949d) == 0x64e6d20 and
            disp(0x3beba23) == 72 and disp(0x3beba83) == disp(0x3bebd09) == 0,
            "position-free account base")
    edge(0x44a945f, "call", 0x4716be0)
    edge(0x3bebad6, "je", 0x3bebc2f)
    edge(0x3bebc3e, "jmp", 0x3bebd04)
    edge(0x3bebb0d, "je", 0x3bebd04)
    require(imm(0x44a94ad) == 0x370 and disp(0x44a94b2) == 8 and
            rip(0x44a9573) == 0x459348 and imm(0x44a95aa) == 8 and
            imm(0x44a95b3) == 72 and disp(0x44a95b7) == 0, "spot token zero first word")
    edge(0x44a94ca, "call", 0x4716cc0)
    edge(0x44a957d, "call", 0x45584b0)
    edge(0x44a95ef, "je", 0x44a9667)
    edge(0x44a966f, "jmp", 0x44a96a9)
    require(disp(0x44a95bf) == 16 and rip(0x44a95da) == 0x64e6498 and
            imm(0x44a96a9) == imm(0x44a96ba) == 2 and imm(0x44a96ad) == 0x28f5c28f5c28f5c3
            and code[0x44a96c1].mnemonic == "add", "no lending contribution, unsigned /100")
    require([code[a].mnemonic for a in (0x44ab3ea, 0x44ab3f5, 0x44ab44c, 0x44ab46a)]
            == ["cvtsi2sd", "mulsd", "cvttsd2si", "cmovle"] and
            imm(0x44ab40f) == 0x7fefffffffffffff and rip(0x29dec80) == 0x4599a0,
            "follower projection and micro-USD scale")
    require(disp(0x44acf09) == 36 and disp(0x44acf02) == 44 and
            disp(0x44acf12) == 120 and rip(0x44acf18) == 0x64e0f70 and
            imm(0x44acf20) == 1_000_000_000, "packed deposit time and lock")
    require(rip(0x44acf75) == 0x64e0f78 and rip(0x44acfe1) == 0x64e0aa0 and
            rip(0x44ad003) == 0x4679d0, "calendar addition")
    edge(0x44acfe9, "je", 0x44acffb)
    require(imm(0x29decbe) == 13 and imm(0x29decf2) == 511 and
            imm(0x29ded2e) == 86_400 and imm(0x29ded3a) == 0x431bde83 and
            imm(0x29ded41) == 50 and imm(0x29ded45) == 1000 and
            code[0x29ded54].mnemonic == "cmovg", "nonnegative Unix milliseconds")
    require(disp(0x29ded6d) == 8 and disp(0x29ded72) == 16 and
            disp(0x29ded63) == 24 and disp(0x29ded5c) == 40, "payload fields")
    edge(0x2f00e12, "call", 0x2ef8d60)
    edge(0x2ef8db1, "call", 0x2ead5a0)
    for va in (0x2ead5e1, 0x2ead626):
        edge(va, "call", 0x2ed8510)
    require(imm(0x2ef9048) == 200 and imm(0x2ead5c7) == 91 and
            imm(0x2ead665) == 93 and imm(0x2ead615) == 44 and
            imm(0x2ead5f7) == imm(0x2ead62b) == 40, "HTTP array")
    for label, pointer, size, width, call, writer in [
        (0x2ed854b, 0x641cc1, 0x2ed8557, 12, 0x2ed855c, 0x2ec45d0),
        (0x2ed8571, 0x641db0, 0x2ed857d, 6, 0x2ed8585, 0x2ebfd30),
        (0x2ed859a, 0x641d57, 0x2ed85a6, 20, 0x2ed85ae, 0x2ebf720),
    ]:
        require(rip(label) == pointer and imm(size) == width, "wire fields")
        edge(call, "call", writer)


    edge(0x2ebf7cc, "call", 0x2eac1f0)
    require(imm(0x2eac1fe) == 20 and rip(0x2eac220) == 0x640929 and
            imm(0x2eac247) == 10000 and imm(0x2eac281) == 100, "integer writer")


check_equities(ops)
for va, field in [(0x2a49e26, "disp"), (0x2350c17, "disp"), (0x2350dcd, "imm"),
                  (0x29dec24, "disp"), (0x29dec45, "imm"), (0x29dec66, "disp"),
                  (0x29dec72, "imm"), (0x44ab164, "imm"), (0x44ab16c, "imm"),
                  (0x3beba23, "disp"), (0x44a94ad, "imm"), (0x44a9573, "disp"),
                  (0x44a95aa, "imm"), (0x44a95bf, "disp"), (0x44a96ad, "imm"),
                  (0x44ab40f, "imm"), (0x29dec80, "disp"), (0x44acf09, "disp"),
                  (0x44acf12, "disp"), (0x44ad003, "disp"), (0x29ded3a, "imm"),
                  (0x29ded45, "imm"), (0x29ded63, "disp"), (0x2ead62b, "imm"),
                  (0x2ed854b, "disp"), (0x2ed8585, "imm"), (0x2ed85a6, "imm"),
                  (0x2ebf7cc, "imm"), (0x2eac220, "disp")]:
    insn = ops[va]
    offset = getattr(insn, field + "_offset")
    require(offset > 0, "control field unavailable")
    altered = bytearray(insn.bytes)
    altered[offset] ^= 1
    replacement, = decoder.disasm(bytes(altered), va)
    try:
        check_equities({**ops, va: replacement})
    except ValueError as error:
        report.append(f"rejected {va:#x} {altered.hex()} ({error})")
    else:
        raise ValueError(f"surviving control at {va:#x}")

print("\n".join(report))
