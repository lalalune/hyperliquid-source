"""RE-012 #11361. Trace the node #115 fresh userRole vault and sub-account response."""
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


kind, addend = rel[0x64dfb50]
require(kind & 0xffffffff == 6 and addend == 0, "expected GLOB_DAT")
symtab = by_name[".dynsym"]["address"]
offset, = struct.unpack("<I", read(".dynsym", symtab + (kind >> 32) * 24, 4))
require(read(".dynstr", by_name[".dynstr"]["address"] + offset, 7) == b"memcmp\x00",
        "comparison routine")
report.append(f"0x64dfb50 GLOB_DAT symbol {kind >> 32} memcmp")

for tag, (name, handler) in enumerate([(b"missing", 0x2ee27cc), (b"user", 0x2ee2987),
                                       (b"agent", 0x2ee2894), (b"vault", 0x2ee294c),
                                       (b"subAccount", 0x2ee280a)]):
    dispatch(0x64230c, tag, handler)
    desc = 0x64612c8 + tag * 40
    for slot, label in [(desc, b"UserRole"), (desc + 16, name)]:
        kind, string = rel[slot]
        size, = struct.unpack("<Q", read(".data.rel.ro", slot + 8, 8))
        require(kind == 8 and read(".rodata", string, size) == label, "role label")
        report.append(f"{slot:#x} -> {string:#x} {label.decode('ascii')}")

for va, label in [(0x929376, b"ust"), (0x92938e, b"vlt"), (0x9295d5, b"sub_account_tracker"),
                  (0x916947, b"user_to_sub_accounts"), (0x91695b, b"sub_account_to_master"),
                  (0x459e24, b"role"), (0x45a158, b"data"), (0x6423c4, b"master"),
                  (0x642358, b"}")]:
    require(read(".rodata", va, len(label)) == label, "field label")
    report.append(f"{va:#x} {label.decode('ascii')}")

# Each line begins with an FDE start followed by selected instructions.
sites = """
5481900 5481b43 5481b4a 5481b52 5481b61 5481b6e 5481c73 5481c80 5481dd9 5481de6 5481e67 5481e74
5673e00 5673e0b 5673e0e 5673e1e 5673e25 5673e36 5673e47 5673e4a 5673e4d 5673e4f 5673e65 5673e74
5677f60 5677f65 5677f71 5677f78 5677f83 5677f91 5677f9c
4d6e720 4d6e730 4d6e74e 4d6e780 4d6e79c 4d6e7a3 4d6e7ab 4d6e7be 4d6e7c1 4d6e7d9 4d6e7e0 4d6e7e8 4d6e7f3 4d6e7ff 4d6e802
2b7cdb0 2b7cdbe 2b7cdc1 2b7cdc4 2b7cdd5 2b7cddf 2b7cde4 2b7cde7 2b7cdfa 2b7cdfc 2b7ce10 2b7ce11 2b7ce15 2b7ce19 2b7ce1e 2b7ce23 2b7ce25 2b7ce2c 2b7ce37 2b7ce41 2b7ce4c 2b7ce58 2b7ce5b 2b7ce62 2b7ce6e 2b7ce7a 2b7ce81 2b7ce90 2b7ce93 2b7ce95 2b7ce99 2b7ce9e 2b7cea1 2b7cea4 2b7cea6 2b7cea9 2b7ceac 2b7ceaf 2b7ceb1 2b7ceb4 2b7ceb8 2b7cebb 2b7cebd 2b7cebf 2b7cec2 2b7cec4 2b7cec8 2b7cecd 2b7ced2 2b7cee0 2b7cee7 2b7ceef 2b7cef4 2b7cefb 2b7cefe 2b7cf03 2b7cf06 2b7cf08 2b7cf0a 2b7cf0f 2b7cf16 2b7cf1b 2b7cf20 2b7cf24 2b7cf28 2b7cf2d 2b7cf32 2b7cf39 2b7cf3c 2b7cf42 2b7cf46 2b7cf48 2b7cf4f 2b7cf54 2b7cf5a 2b7cf5f 2b7cf64 2b7cf68 2b7cf6c 2b7cf70 2b7cf76 2b7cf78 2b7cf7a 2b7cf7c 2b7cf83 2b7cf8a 2b7cf91 2b7cf94 2b7cf99 2b7cf9c 2b7cf9f 2b7cfa2 2b7cfa7 2b7cfa9 2b7cfab 2b7cfae 2b7cfb4 2b7cfbb 2b7cfbf 2b7cfc3 2b7cfc7 2b7cfcb 2b7cfd1 2b7cfd7 2b7cfd9 2b7cfde 2b7cfe8 2b7cfee 2b7cff2 2b7cff4 2b7d000 2b7d00f 2b7d020 2b7d025 2b7d027 2b7d029 2b7d03f 2b7d059 2b7d069 2b7d06e 2b7d070 2b7d073 2b7d079 2b7d07b
24cd450 24cd45b 24cd45f 24cd465 24cd467 24cd46a 24cd480 24cd483 24cd485 24cd489 24cd492 24cd49a 24cd49d 24cd4a0 24cd4a3 24cd4a5 24cd4a8 24cd4aa 24cd4d3 24cd4d6 24cd4d8 24cd4e0 24cd4e7 24cd4eb 24cd4ee 24cd4f3 24cd4f6 24cd51c 24cd526 24cd531 24cd53f 24cd54c 24cd556 24cd55e 24cd564 24cd566 24cd571 24cd576 24cd57b 24cd580 24cd5bc 24cd5c6 24cd5ce 24cd5dd 24cd5ea 24cd5f4 24cd5fc 24cd60e 24cd610 24cd615 24cd61b 24cd62c
2ee27b0 2ee27b9 2ee27bc 2ee27c3 2ee27c7 2ee27ca 2ee280a 2ee2821 2ee2837 2ee283e 2ee2848 2ee284d 2ee285b 2ee285e 2ee286d 2ee2877 2ee287c 2ee2881 2ee288f 2ee2919 2ee2936 2ee293d 2ee2942 2ee294c 2ee2960 2ee2977 2ee297e 2ee2985 2ee29c0 2ee29c5 2ee29ca 2ee29fb
2ebd950 2ebd985 2ebd9eb 2ebd9f6 2ebd9f9 2ebda0a
2ee2c00 2ee2c09 2ee2c1c 2ee2c32 2ee2c3c 2ee2c41 2ee2c6d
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


def check_roles(code):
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

    for va, target in [(0x5481c80, 0x5673e00), (0x5481e74, 0x5677f60),
                       (0x4d6e802, 0x52b5fc0), (0x2b7cddf, 0x4716b00),
                       (0x2b7cefe, 0x24cd450), (0x2b7cf94, 0x4717440),
                       (0x2b7cfa2, 0x3ed25b0), (0x2ee284d, 0x2ebd0a0),
                       (0x2ee29ca, 0x2ebd0a0), (0x2ee2881, 0x2ebd950),
                       (0x2ee2c41, 0x2ec45d0)]:
        edge(va, "call", target)
    edge(0x5677f9c, "jmp", 0x4d6e720)
    require(rip(0x5673e1e) == 0x92938e and imm(0x5673e25) == 3, "vlt")
    require(rip(0x5677f71) == 0x9295d5 and imm(0x5677f78) == 19, "sub_account_tracker")
    require(rip(0x4d6e79c) == 0x916947 and imm(0x4d6e7a3) == 20 and
            rip(0x4d6e7d9) == 0x91695b and imm(0x4d6e7e0) == 21, "sub-account fields")
    require(disp(0x2b7cdd5) == disp(0x5481dd9) + 0x90 and imm(0x2b7cdfa) == 2,
            "agent hit")
    edge(0x2b7cde7, "je", 0x2b7ce11)
    require(disp(0x2b7ce25) == disp(0x5481c73) == disp(0x2b7cef4) == 0x1588,
            "vault slot")
    edge(0x2b7ce2c, "jno", 0x2b7cef4)
    edge(0x2b7ce41, "je", 0x2b7cf1b)
    edge(0x2b7cee0, "jb", 0x2b7cf1b)
    require(disp(0x2b7ce62) == 0x7f0 and disp(0x2b7ce6e) == 0x8ce and
            disp(0x2b7cee7) == 0x8d0, "tree layout")
    edge(0x2b7cec4, "je", 0x2b7cf0f)
    for width, via in [(0x2b7ce99, 0x2b7ce5b), (0x24cd489, 0x24cd492),
                       (0x24cd526, 0x24cd531), (0x24cd556, 0x24cd55e),
                       (0x24cd5c6, 0x24cd5ce), (0x24cd5f4, 0x24cd5fc)]:
        require(imm(width) == 20 and rip(via) == 0x64dfb50, "vault address memcmp")
    edge(0x24cd465, "je", 0x24cd4d3)
    edge(0x24cd4f6, "je", 0x24cd61b)
    edge(0x24cd566, "je", 0x24cd57b)
    require(imm(0x24cd54c) == imm(0x24cd5ea) == 0xd0 and imm(0x24cd4ee) == 1 and
            code[0x24cd57b].mnemonic == "xor" and code[0x24cd615].mnemonic == "setne",
            "deque returns zero on equality")
    edge(0x2b7cf06, "jne", 0x2b7cf20)
    require(imm(0x2b7cf08) == imm(0x2b7cf0f) == 3, "vault tag")
    edge(0x2b7cf0a, "jmp", 0x2b7cdfc)
    edge(0x2b7cf16, "jmp", 0x2b7cdfc)
    base = disp(0x5481e67) + imm(0x4d6e7f3)
    require(base == disp(0x2b7cf7c) == 0x4810 and disp(0x2b7cf32) == base + 16 and
            disp(0x2b7cf48) == disp(0x2b7cfb4) == base + 8, "reverse tracker slot")
    edge(0x2b7cf3c, "je", 0x2b7cfde)
    edge(0x2b7cf46, "jne", 0x2b7cf7c)
    require(imm(0x2b7cf42) == 1 and disp(0x2b7cf4f) == 8 and disp(0x2b7cf5a) == 24 and
            imm(0x2b7cf70) == 0xffff, "singleton equality")
    edge(0x2b7cf76, "jne", 0x2b7cfde)
    edge(0x2b7cf7a, "jmp", 0x2b7cfbb)
    edge(0x2b7cfa9, "je", 0x2b7cfde)
    edge(0x2b7cfae, "jae", 0x2b7d080)
    require(code[0x2b7cfbb].operands[1].mem.scale == 2 and imm(0x2b7cfbf) == 4 and
            disp(0x2b7cfcb) == 28 and disp(0x2b7cfc3) == 44 and
            disp(0x2b7cfd1) == 1 and disp(0x2b7cfc7) == 17 and imm(0x2b7cfd7) == 4,
            "reverse row to master payload")
    edge(0x2b7cfd9, "jmp", 0x2b7cdfc)
    require(rip(0x5481b43) == 0x929376 and imm(0x5481b4a) == 3 and
            disp(0x5481b61) + 16 == disp(0x2b7cfde) and imm(0x2b7d027) == imm(0x2b7d06e) == 1
            and code[0x2b7d079].mnemonic == "xor", "final independent ust lookup")
    require(rip(0x2ee27bc) == 0x64230c and rip(0x2ee2977) == rip(0x2ee2837) == 0x459e24 and
            rip(0x2ee297e) == 0x6461340 and rip(0x2ee283e) == 0x6461368 and
            imm(0x2ee29c5) == imm(0x2ee2848) == 4, "role names")
    edge(0x2ee2985, "jmp", 0x2ee29c0)
    require(code[0x2ee285b].mnemonic == "inc" and rip(0x2ee286d) == 0x45a158 and
            imm(0x2ee287c) == 4 and rip(0x2ee2c32) == 0x6423c4 and imm(0x2ee2c3c) == 6,
            "data.master")
    edge(0x2ebda0a, "jmp", 0x2ee2c00)
    edge(0x2ee288f, "jmp", 0x2ee2919)
    require(imm(0x2ee2821) == imm(0x2ee2960) == imm(0x2ee2c1c) == ord("{") and
            imm(0x2ee29fb) == imm(0x2ee2c6d) == ord("}") and rip(0x2ee2936) == 0x642358 and
            imm(0x2ebd985) == ord(",") and imm(0x2ebd9eb) == ord(":"), "delimiters")


check_roles(ops)
report.append("fresh lookup order: agent, vlt, sub_account_to_master, ust")
for va, field in [(0x5673e1e, "disp"), (0x5677f71, "disp"), (0x4d6e7d9, "disp"),
                  (0x4d6e7f3, "imm"), (0x2b7cde7, "imm"), (0x2b7ce25, "disp"),
                  (0x2b7cec4, "imm"), (0x2b7ce99, "imm"), (0x24cd55e, "disp"),
                  (0x24cd5ea, "imm"), (0x2b7cf06, "imm"), (0x2b7cf08, "imm"),
                  (0x2b7cf0f, "imm"), (0x2b7cf76, "imm"), (0x2b7cf7c, "disp"),
                  (0x2b7cfa2, "imm"), (0x2b7cfa9, "imm"), (0x2b7cfae, "imm"),
                  (0x2b7cfbf, "imm"), (0x2b7cfc3, "disp"), (0x2b7cfd1, "disp"),
                  (0x2b7cfd7, "imm"), (0x2b7cfde, "disp"), (0x2ee297e, "disp"),
                  (0x2ee29fb, "imm"), (0x2ee283e, "disp"), (0x2ee286d, "disp"),
                  (0x2ee2c32, "disp"), (0x2ee2c41, "imm"), (0x2ee2c3c, "imm")]:
    insn = ops[va]
    offset = getattr(insn, field + "_offset")
    require(offset > 0, "control field unavailable")
    altered = bytearray(insn.bytes)
    altered[offset] ^= 1
    replacement, = decoder.disasm(bytes(altered), va)
    try:
        check_roles({**ops, va: replacement})
    except ValueError as error:
        report.append(f"rejected {va:#x} {altered.hex()} ({error})")
    else:
        raise ValueError(f"surviving control at {va:#x}")

print("\n".join(report))
