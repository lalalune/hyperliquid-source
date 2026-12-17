"""RE-012 #11361. Trace the node #115 main clearinghouse perpDexs response."""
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


for index, label in [(0, b"fileSnapshot"), (34, b"marginTable"),
                     (35, b"perpDexs"), (36, b"allPerpMetas")]:
    ptr = 0x643a9e0 + 16 * index
    kind, string = rel[ptr]
    size, = struct.unpack("<Q", read(".data.rel.ro", ptr + 8, 8))
    require(kind == 8 and read(".rodata", string, size) == label, "request label")
    report.append(f"{ptr:#x} request[{index}] -> {string:#x} {label.decode('ascii')}")

kind, addend = rel[0x64df508]
require(kind & 0xffffffff == 6 and addend == 0, "expected GLOB_DAT")
symtab = by_name[".dynsym"]["address"]
offset, = struct.unpack("<I", read(".dynsym", symtab + (kind >> 32) * 24, 4))
require(read(".dynstr", by_name[".dynstr"]["address"] + offset, 7) == b"memcpy\x00",
        "copy routine")
report.append(f"0x64df508 GLOB_DAT symbol {kind >> 32} memcpy")

dispatch(0x600060, 35, 0x29759c9)
dispatch(0x5fff80, 39, 0x2973adf)
dispatch(0x642598, 37 - 2, 0x2f00d56)
for slot, target in [(0x6443170 + 24, 0x297f3b0), (0x6442bc0 + 24, 0x29782b0),
                     (0x64e6c68, 0x2f14cd0)]:
    require(rel[slot] == (8, target), "RELATIVE")
    report.append(f"{slot:#x} RELATIVE -> {target:#x}")

# Each line starts with an FDE start followed by selected instructions.
sites = """
29738e0 29738fe 297396d 2973971 297397b 297397e 2973981 2973985 2973988 297398f 2973993 2973996 29759c9 29759d4 29759e3 29759ea 29759f4 2973adf 2973ae6 2973af2 2973af5 2973afd 2973b00 2973b0d 29745be 29745df 29745e6 29745ec 2975bed 2975bf2 2975bf6 2975c0c 2975c0f 2975c13
297f3b0 297f414 297f430 297f435 297f43a 297f43c 297f457
29782b0 29782fc 2978301 2978306 297830a 297830f
29b7d70 29b7de9 29b85f2
2a48e80 2a48f77 2a48f7e 2a48f85 2a48f8c 2a48f93 2a48f96 2a48f9e 2a48fae 2a48fb1 2a48fb7 2a490a3 2a490aa 2a490b1 2a490b8 2a490bf 2a490c2 2a490c7 2a490d1 2a490d4 2a490da 2a49133 2a49140 2a49151 2a49156 2a491a7 2a491b1 2a49483 2a49490 2a49494 2a49499
294b8d0 294b8e1 294b8e4 294b8ef 294b8f2 294b8fd 294b910 294b913 294b917 294b921 294b924 294b92d 294b938 294b940 294b942 294b947 294b988 294b98f 294b950 294b955 294b95a 294b95d 294b960 294b966 294b969 294b970 294b977 294b97c 294b986 294b991 294b99a 294b9a1 294b9a3 294b9c5 294b9dc 294b9e2 294b9e7 294b9ec 294b9f4
226cbc0 226cc00 226cc04 226cc08 226ce15 226ce18 226ce1b 226ce43 226ce4f 226ce59
274fba0 274fbb1 2750105 2750112
282fca0 282fcd3 282fcd9 282fce8 282fceb 282fcf3
2bc2700 2bc2717 2bc2721 2bc2725 2bc2728 2bc273f 2bc275a 2bc2775 2bc294c
2f00c30 2f00c3f 2f00c42 2f00c4b 2f00c52 2f00c59 2f00c5d 2f00c60 2f00d56 2f00d60
2ef5530 2ef5544 2ef5581 2ef5589 2ef558c 2ef55a7 2ef55ac 2ef55b4 2ef55b7 2ef55da 2ef5809 2ef580d 2ef5818 2ef5822
2eb4e10 2eb4e1c 2eb4e20 2eb4e38 2eb4e43 2eb4e46 2eb4e48 2eb4e4a 2eb4e4d 2eb4e63 2eb4e72 2eb4e7a 2eb4e84 2eb4e88 2eb4e9e 2eb4ea9 2eb4eb5 2eb4ebc 2eb4ec6 2eb4f10 2eb4f1b 2eb4f1e 2eb4f37
"""

ops = {}
decoder = Cs(CS_ARCH_X86, CS_MODE_64)
decoder.detail = True
for line in sites.strip().splitlines():
    start, *selected = [int(x, 16) for x in line.split()]
    end = bounds[start]
    code = read(".text", start, end - start)
    insns = {i.address: i for i in decoder.disasm(code, start)}
    require(sum(i.size for i in insns.values()) == len(code), "short decode")
    report.append(f"FDE {start:#x}..{end:#x} {sha256(code).hexdigest()}")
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


def witness(code):
    def immediate(va):
        value = code[va].operands[-1]
        require(value.type == X86_OP_IMM, f"missing immediate {va:#x}")
        return value.imm

    def displacement(va):
        value, = [op for op in code[va].operands if op.type == X86_OP_MEM]
        return value.mem.disp

    def literal(va):
        return immediate(va).to_bytes(code[va].operands[0].size, "little")

    # Pair the field and variant in the independent MessagePack writer
    # with the clearinghouse visited by the collector.
    require(immediate(0x226cc08) == immediate(0x2a48f8c) ==
            immediate(0x2a490b8) == immediate(0x294b970) == 0x510, "source stride")
    require(displacement(0x2750105) == displacement(0x294b988) == 0x378, "metadata slot")
    mask = (1 << 64) - 1
    niche = (immediate(0x2bc2717) + displacement(0x2bc2721)) & mask
    require(code[0x2bc2728].mnemonic == "jne" and literal(0x2bc2775) == b"Main"
            and literal(0x2bc294c) == b"Hip3", "metadata arms")
    require(niche == (immediate(0x294b8fd) & mask) == (immediate(0x294b97c) & mask)
            == (immediate(0x2eb4ebc) & mask) == 1 << 63, "Main sentinel")
    require(code[0x294b98f].mnemonic == "je" and immediate(0x294b98f) == 0x294b950,
            "Main copy edge")
    require(immediate(0x2a48fb7) == immediate(0x2a490da) ==
            immediate(0x294b955) == immediate(0x294b969) ==
            immediate(0x2eb4eb5) == immediate(0x2eb4ec6) == 0x110, "output stride")

    # The signed subtraction 0 - MIN overflows, so JNO skips the
    # first null store for every value except this one.
    require(code[0x2eb4e48].op_str == "eax, eax" and
            code[0x2eb4e4a].op_str == "rax, qword ptr [r14]" and
            code[0x2eb4e4d].mnemonic == "jno" and immediate(0x2eb4e4d) == 0x2eb4e74,
            "first row branch")
    require(literal(0x2eb4e63) == literal(0x2eb4f37), "first and later null disagree")
    out = literal(0x2eb4e38) + literal(0x2eb4e63) + literal(0x2eb4e9e)
    require(immediate(0x2eb4e84) == 1 and out == b"[null]", "one main row")
    require(immediate(0x2ef5818) == 200, "status")
    return out


report.append(f"one Main clearinghouse: HTTP 200 {witness(ops).decode('ascii')}")
for va, field in [(0x226cc08, "imm"), (0x2750105, "disp"), (0x294b8fd, "imm"),
                  (0x294b98f, "imm"), (0x294b969, "imm"), (0x2bc2775, "imm"),
                  (0x2eb4e63, "imm"), (0x2eb4e84, "imm"), (0x2ef5818, "imm")]:
    insn = ops[va]
    offset = getattr(insn, field + "_offset")
    require(offset > 0, "control field unavailable")
    altered = bytearray(insn.bytes)
    altered[offset] ^= 1
    replacement, = decoder.disasm(bytes(altered), va)
    try:
        witness({**ops, va: replacement})
    except ValueError as error:
        report.append(f"rejected {va:#x} {altered.hex()} ({error})")
    else:
        raise ValueError(f"surviving control at {va:#x}")

print("\n".join(report))
