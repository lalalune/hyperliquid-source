"""RE-012 #11361. Trace the node #115 leadingVaults response."""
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


# The preceding #3921 trace links the request to 0x2a55b20.
dispatch(0x600060, 16, 0x2975acc)
dispatch(0x642598, 19 - 2, 0x2f0111c)
for va, literal in [(0x92938e, b"vlt"), (0x641cb0, b"address"), (0x45a108, b"name")]:
    require(read(".rodata", va, len(literal)) == literal, "field name")
    report.append(f"{va:#x} {literal.decode('ascii')}")
for slot, name in [(0x64df508, b"memcpy"), (0x64dfb50, b"memcmp")]:
    kind, addend = rel[slot]
    require(kind & 0xffffffff == 6 and addend == 0, "expected GLOB_DAT")
    symtab = by_name[".dynsym"]["address"]
    offset, = struct.unpack("<I", read(".dynsym", symtab + (kind >> 32) * 24, 4))
    require(read(".dynstr", by_name[".dynstr"]["address"] + offset, len(name) + 1) == name + b"\x00",
            "symbol name")
    report.append(f"{slot:#x} GLOB_DAT symbol {kind >> 32} {name.decode('ascii')}")

# FDE start followed by selected instruction ranges, inclusive.
sites = """
5481900 5481c73-5481c80
5673e00 5673e0b-5673e36 5673e47-5673e4d
2a55b20 2a55bf4 2a55c45-2a55ca4 2a55d3b 2a55d6d-2a55ece 2a560f1-2a56177
23703e0 23703f1-23704b6 23704cf-23704ed 2370516-237055d 2370579-23705a2 2370600-23706c6 23706df-23706fb 2370728-2370739 2370785-23707dd
2390bf0 2390bf1-2390c6d 2390cbe-2390d59 2390db1-2390dde
2b7cdb0 2b7ce23-2b7ce2c 2b7ce5b-2b7ce6e 2b7ce90-2b7cec4 2b7cee7-2b7cefe
24cd450 24cd45b-24cd498 24cd4b0-24cd4b5 24cd51c-24cd546 24cd54c-24cd566 24cd5bc-24cd5e4 24cd5ea-24cd615
2f00c30 2f0111c-2f01126
2efa530 2efa581 2efa818
2eb4cf0 2eb4d17-2eb4d4b 2eb4d65-2eb4d7b 2eb4dac-2eb4db5
2ed8b10 2ed8b19-2ed8b81 2ed8bb0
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
        require(lo in insns and hi in insns and lo <= hi, "instruction bounds")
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


def check_vaults(code):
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

    require(rip(0x5673e1e) == 0x92938e and imm(0x5673e25) == 3 and
            disp(0x5481c73) == disp(0x2a55c66) == disp(0x2a55d8e) == 0x1588,
            "vlt slot")
    edge(0x5481c80, "call", 0x5673e00)
    edge(0x2a55c73, "jno", 0x2a55dd2)
    edge(0x2a55da0, "jno", 0x2a55e09)
    edge(0x2a55ca4, "jmp", 0x2a55e7c)
    edge(0x2a55dcd, "jmp", 0x2a56122)
    edge(0x2a55dfd, "ja", 0x2a55e51)
    edge(0x2a55e38, "ja", 0x2a560f7)
    require(disp(0x2a55dd2) == disp(0x2a55e09) == 0x15a0 and
            disp(0x2a55dde) == disp(0x2a55e19) == 0x1598 and
            disp(0x2a55e51) == disp(0x2a560f7) == 0x1590, "length head buffer")
    require(all(imm(a) == 208 for a in [0x2a55e58, 0x2a55e62, 0x2a55e6c,
                                        0x2a560fe, 0x2a56108, 0x2a56112]) and
            imm(0x2a55e76) == imm(0x2a5611c) == 2, "two deque spans")
    for call in [0x2a55ece, 0x2a56177]:
        edge(call, "call", 0x23703e0)
    require(disp(0x2a55ebc) - disp(0x2a55ec9) == disp(0x2370464) == 72 and
            disp(0x2a56162) - disp(0x2a56172) == disp(0x2370674) - 64 == 72,
            "requested leader")
    require(imm(0x2370400) == imm(0x2370600) == 2 and
            disp(0x2370434) == disp(0x237063f) == 208 and
            disp(0x237043f) == disp(0x237064b) == 24, "deque key then vault")
    edge(0x237042e, "je", 0x2370506)
    edge(0x2370639, "je", 0x2370714)
    for call in [0x2370453, 0x2370663]:
        edge(call, "call", 0x2390bf0)
    require(disp(0x2390bf1) == 64 and disp(0x2390c60) == disp(0x2390d33) == 0x8d0 and
            disp(0x2390cff) == 0x8cc and disp(0x2390c1b) == disp(0x2390d09) == 0x8ce and
            imm(0x2390d1b) == 0x8d8 and disp(0x2390d52) == 1, "tree successor")
    edge(0x2390c25, "jae", 0x2390cf0)
    edge(0x2390d10, "jae", 0x2390cf0)
    edge(0x2390d15, "je", 0x2390d52)
    require(code[0x2390db1].operands[1].mem.scale == code[0x2390db5].operands[1].mem.scale == 4
            and imm(0x2390db9) == disp(0x2b7ce62) == 0x7f0 and
            imm(0x2390dbf) == 184 and imm(0x2390dc9) == 8, "tree key and value arrays")

    # Cross-check comparison order at the independent vault membership lookup.
    require(disp(0x2b7ce25) == disp(0x2b7cef4) == 0x1588 and
            rip(0x2b7ce5b) == 0x64dfb50 and imm(0x2b7ce99) == 20 and
            imm(0x2b7cebb) == 1, "tree search")
    edge(0x2b7cebd, "je", 0x2b7ce90)
    edge(0x2b7cefe, "call", 0x24cd450)
    for stride, size, compare, choose in [(0x24cd51c, 0x24cd526, 0x24cd531, 0x24cd53f),
                                          (0x24cd5bc, 0x24cd5c6, 0x24cd5ce, 0x24cd5dd)]:
        require(imm(stride) == 208 and imm(size) == 20 and rip(compare) == 0x64dfb50 and
                code[choose].mnemonic == "cmovg", "ascending deque search")

    for head, tail, mask, mismatch, flag, closed, loop in [
        (0x2370468, 0x2370478, 0x2370491, 0x2370496, 0x237049c, 0x23704a3, 0x2370400),
        (0x237067c, 0x237068c, 0x23706a5, 0x23706aa, 0x23706b0, 0x23706b7, 0x2370600),
    ]:
        require(disp(head) == 160 and disp(tail) == 176 and imm(mask) == 0xffff and
                disp(flag) == 180 and imm(flag) == 0, "leader and closed")
        edge(mismatch, "jne", loop)
        edge(closed, "jne", loop)
    require(disp(0x23704a9) == disp(0x23706bd) == 48 and
            disp(0x23704b6) == disp(0x23706c6) == 40 and
            rip(0x23704d8) == rip(0x23706e8) == 0x64df508, "name descriptor")
    require(disp(0x23704e9) == disp(0x2370537) == disp(0x23706f8) == disp(0x2370728) == 16
            and disp(0x2370581) == disp(0x23707a4) == 24 and
            disp(0x2370589) == disp(0x23707b2) == 40, "key for empty and nonempty names")
    edge(0x23707c4, "jmp", 0x2370600)
    edge(0x2f01126, "call", 0x2efa530)
    edge(0x2efa581, "call", 0x2eb4cf0)
    for call in [0x2eb4d31, 0x2eb4d76]:
        edge(call, "call", 0x2ed8b10)
    require(imm(0x2efa818) == 200 and imm(0x2eb4d17) == ord("[") and
            imm(0x2eb4db5) == ord("]") and imm(0x2eb4d65) == ord(",") and
            imm(0x2eb4d47) == imm(0x2eb4d7b) == 48, "HTTP array")
    edge(0x2eb4d25, "je", 0x2eb4dac)
    require(disp(0x2ed8b47) == 24 and rip(0x2ed8b4b) == 0x641cb0 and
            rip(0x2ed8b6d) == 0x45a108 and imm(0x2ed8b57) == 7 and
            imm(0x2ed8b79) == 4, "address and name")
    edge(0x2ed8b5c, "call", 0x2ec45d0)
    edge(0x2ed8b81, "call", 0x2ebc990)


check_vaults(ops)
for va, field in [(0x2a55c66, "disp"), (0x2a55da0, "imm"), (0x2a55dfd, "imm"),
                  (0x2a55e19, "disp"), (0x2a55e62, "imm"), (0x2a56112, "imm"),
                  (0x2a56162, "disp"), (0x237043f, "disp"), (0x237063f, "disp"),
                  (0x2370663, "imm"), (0x2390c60, "disp"), (0x2390d1b, "imm"),
                  (0x2390db9, "imm"), (0x2390dbf, "imm"), (0x24cd5c6, "imm"),
                  (0x2b7ce99, "imm"), (0x2370496, "imm"), (0x23706b0, "disp"),
                  (0x23704a9, "disp"), (0x23706c6, "disp"), (0x2370728, "disp"),
                  (0x23707a4, "disp"), (0x2eb4d47, "imm"), (0x2ed8b4b, "disp"),
                  (0x2ed8b79, "imm")]:
    insn = ops[va]
    offset = getattr(insn, field + "_offset")
    require(offset > 0, "control field unavailable")
    altered = bytearray(insn.bytes)
    altered[offset] ^= 1
    replacement, = decoder.disasm(bytes(altered), va)
    try:
        check_vaults({**ops, va: replacement})
    except ValueError as error:
        report.append(f"rejected {va:#x} {altered.hex()} ({error})")
    else:
        raise ValueError(f"surviving control at {va:#x}")

print("\n".join(report))
