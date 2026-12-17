"""RE-012 #11361. Trace the node #115 main clearinghouse perpDexLimits response."""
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


slot = 0x643a9e0 + 16 * 32
kind, string = rel[slot]
size, = struct.unpack("<Q", read(".data.rel.ro", slot + 8, 8))
require(kind == 8 and read(".rodata", string, size) == b"perpDexLimits", "request label")
report.append(f"{slot:#x} request[32] -> {string:#x} perpDexLimits")
dispatch(0x600060, 32, 0x2976623)
dispatch(0x5fff80, 36, 0x29743d5)
dispatch(0x5ffef8, 0, 0x296883b)
dispatch(0x6001fc, 0, 0x297e38b)
dispatch(0x642598, 38 - 2, 0x2f00d72)
for slot, target in [(0x6441a48 + 24, 0x2968810), (0x6442e50 + 24, 0x297e360),
                     (0x6442c80 + 24, 0x29789a0), (0x64e6a68, 0x446af70)]:
    require(rel[slot] == (8, target), "RELATIVE")
    report.append(f"{slot:#x} RELATIVE -> {target:#x}")

# Each line starts with an FDE start followed by selected instructions.
sites = """
29738e0 29738fe 2973988 2976623 2976626 297662a 2976632 2976637 2976648 2976650 297665f 2976666 2976670 29743d5 29743dc 29743e8 29743eb 29743f1 29743f8 2974405 297543a 29754a1 29754a8 29754aa 29754ad 29754b4 29754ba 297685e 2975bf2 2975bf6 2975c0c 2975c0f
29683d0 29683da 29683dd 29683e1 29683e5 29683f4 2968412 2968416 296842d 2968431
2968810 296882b 296883f 2968842 2968846 2968854 2968858 2968873 29688a9 29688ae 29688b3 29688ef 29688f4 296890b 296890f 2968916 2968929 296892c 2968931 2968937 2968958
297e360 297e37b 297e394 297e397 297e39b 297e3c3 297e3c6 297e3ca 297e3e3 297e405 297e408 297e44b 297e47a
29789a0 29789c0 29789c4 29789c9 29789cc 2978a0b 2978a0e 2978a10 2978a3c
29c3bc0 29c3bd1 29c3be0 29c3c48 29c3c4b 29c43ec
2a44610 2a44624 2a44630 2a44633 2a4463b 2a4463f 2a4479a 2a447a4 2a447ac 2a447b4 2a447e6 2a4481a 2a44b92 2a44ba4 2a44bac 2a44be1
297b8c0 297b8ce 297b8d1 297b8d4 297b8d8 297b8dc 297b8e8 297b8eb 297b8f1 297b8f8 297b8fa 297b904 297b909 297b90b 297b913 297b919 297b91c 297b921 297b948 297b977 297b99e 297b9a6 297badb 297baf3 297bb1b
446af70 446af81 446af84 446af89 446af8d 446af9d 446afa4 446afb0 446afbe 446afc0 446afc8 446afca 446afd2 446afe2 446afee 446aff3 446aff5 446b007 446b00b 446b011 446b015 446b02a 446b04d 446b053
2f00c30 2f00c42 2f00c52 2f00d72 2f00d7f 2f00d98 2f00d9c 2f00da2
2ef6430 2ef643e 2ef645b 2ef6486 2ef648b 2ef648e 2ef6494 2ef64a0 2ef665d 2ef6748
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


def check_main(code):
    def imm(va):
        operand = code[va].operands[-1]
        require(operand.type == X86_OP_IMM, f"expected an immediate at {va:#x}")
        return operand.imm

    def disp(va):
        operand, = [o for o in code[va].operands if o.type == X86_OP_MEM]
        return operand.mem.disp

    def branch(va, kind, target):
        require(code[va].mnemonic == kind and imm(va) == target, f"{kind} at {va:#x}")

    require(imm(0x2968854) == 101, "upper length bound")
    branch(0x2968858, "jb", 0x29688a6)
    require(disp(0x297b8dc) == 0x1330, "clearinghouse registry")
    require(0x297b8eb + code[0x297b8eb].size + disp(0x297b8eb) == 0x64e6a68,
            "lookup relocation")
    branch(0x446af84, "je", 0x446afee)
    branch(0x446aff3, "je", 0x446b02a)
    require(disp(0x446afee) == 16 and disp(0x446aff5) == 8, "registry count and data")
    require(imm(0x446b00b) == imm(0x297b8f1) == imm(0x297bb1b) ==
            imm(0x29754a1) == 0x1a2, "success tags")
    branch(0x297b8f8, "jne", 0x297b921)
    require(code[0x297b909].mnemonic == "xor" and code[0x297b909].op_str == "eax, eax"
            and code[0x297b90b].mnemonic == "cmp" and disp(0x297b90b) == 0x378,
            "zero minus metadata discriminator")
    branch(0x297b913, "jno", 0x297b99e)
    branch(0x297b91c, "jmp", 0x297baf3)
    require(code[0x297b919].mnemonic == "inc" and code[0x297b919].op_str == "rcx"
            and disp(0x297baf3) == 8, "Main limits payload")
    branch(0x29754a8, "jne", 0x29754bf)
    require(imm(0x29754b4) == 38, "HTTP variant")
    require(imm(0x297b8fa) == imm(0x2ef645b) == -(1 << 63), "payload base")
    require(disp(0x2ef6486) == 1, "writer sentinel offset")
    branch(0x2ef648e, "jne", 0x2ef6655)
    body = imm(0x2ef6494).to_bytes(4, 'little')
    require(imm(0x2ef64a0) == len(body) and body == b"null" and imm(0x2ef6748) == 200,
            "null response")
    return (imm(0x297b8fa) + 1) % (1 << 64)


report.append(f"Main payload {check_main(ops):#x} -> HTTP 200 null")
for va, field in [(0x2968854, "imm"), (0x297b8dc, "disp"), (0x297b8eb, "disp"),
                  (0x446af84, "imm"), (0x446aff5, "disp"), (0x297b8f1, "imm"),
                  (0x297b8f8, "imm"), (0x297b90b, "disp"), (0x297b913, "imm"),
                  (0x297b91c, "imm"), (0x297baf3, "disp"), (0x29754b4, "imm"),
                  (0x2ef6486, "disp"), (0x2ef6494, "imm"), (0x2ef6748, "imm")]:
    insn = ops[va]
    offset = getattr(insn, field + "_offset")
    require(offset > 0, "control field unavailable")
    altered = bytearray(insn.bytes)
    altered[offset] ^= 1
    replacement, = decoder.disasm(bytes(altered), va)
    try:
        check_main({**ops, va: replacement})
    except ValueError as error:
        report.append(f"rejected {va:#x} {altered.hex()} ({error})")
    else:
        raise ValueError(f"surviving control at {va:#x}")

print("\n".join(report))
