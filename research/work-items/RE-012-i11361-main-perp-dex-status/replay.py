"""RE-012 #11361. Trace the node #115 main clearinghouse perpDexStatus response."""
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


slot = 0x643a9e0 + 16 * 38
kind, string = rel[slot]
size, = struct.unpack("<Q", read(".data.rel.ro", slot + 8, 8))
require(kind == 8 and read(".rodata", string, size) == b"perpDexStatus", "request label")
report.append(f"{slot:#x} request[38] -> {string:#x} perpDexStatus")
dispatch(0x600060, 38, 0x297690d)
dispatch(0x5fff80, 35, 0x2974369)
dispatch(0x5fff08, 0, 0x2968b6b)
dispatch(0x60041c, 0, 0x29826eb)
dispatch(0x642598, 40 - 2, 0x2f01492)
for slot, target in [(0x6441a88 + 24, 0x2968b40), (0x6442e30 + 24, 0x29826c0),
                     (0x6442b80 + 24, 0x2979680), (0x64e6a68, 0x446af70),
                     (0x64e5bd8, 0x44a61d0)]:
    require(rel[slot] == (8, target), "RELATIVE")
    report.append(f"{slot:#x} RELATIVE -> {target:#x}")

unit, = struct.unpack("<d", read(".rodata", 0x4599a0, 8))
require(unit == 1_000_000.0, "deposit unit")
report.append(f"0x4599a0 f64 {unit}")
for va, literal in [(0x6443be, b"totalNetDeposit"), (0x459898, bytes.fromhex("c5200000700a0000"))]:
    require(read(".rodata", va, len(literal)) == literal, "literal")
    report.append(f"{va:#x} {literal.hex()}")

# FDE start followed by selected instruction ranges, inclusive.
sites = """
29738e0 29738fe 2973988 297690d-297695a 2974369-297439b 2975337-2975341 2975395-29753c5 297578e 2975bf2-2975bf6 2975c0c-2975c0f
29683d0 29683da-29683f4 2968412-2968431
2968b40 2968b5b-2968b88 2968bd6-2968bfa 2968c1f-2968c8d 2968d29 2968d3d-2968d53
29826c0 29826d7-2982708 2982723-2982768 29827ab-29827da 2982842-2982865
2979680 297969c-29796f0 297971c-297973f
29c0bf0 29c0c01-29c0c07 29c0c53-29c0c61 29c0c75-29c0c7b 29c1416-29c141c
2a50930 2a50941-2a50962 2a50a69-2a50aac 2a50b9b-2a50be0 2a50c94-2a50cb4 2a50dd3-2a50deb 2a50f5d 2a50f8c 2a5124f-2a5127b
446af70 446af81-446af9d 446afb0-446afca 446afee-446b015
44ae810 44aed88-44aedf5
2f00c30 2f00c42 2f00c52 2f01492-2f014a3
2efc6f0 2efc739-2efc741 2efc9d8
2f15560 2f15569 2f1557c-2f155a1 2f155cd
2ebfd30 2ebfd96 2ebfdcb-2ebfdea
2edf980 2edf98c-2edf995 2edf9b5 2edf9c9 2edf9db
44a61d0 44a61da-44a6207 44a6220-44a624d 44a6259-44a6266 44a6278-44a628c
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


def check_status(code):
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

    edge(0x297693a, "call", 0x29683d0)
    edge(0x297695a, "jmp", 0x2974377)
    for vt, poll, expect in [(0x2976949, 0x297437c, 0x6441a88),
                             (0x2968c46, 0x2968c59, 0x6442e30),
                             (0x2982743, 0x2982765, 0x6442b80)]:
        require(rip(vt) == expect and code[poll].mnemonic == "call" and disp(poll) == 24,
                "poll method")
    require(imm(0x2968b84) == 101, "name length limit")
    edge(0x2968b88, "jb", 0x2968bd6)
    edge(0x29796f0, "call", 0x29c0bf0)
    edge(0x29c0c7b, "call", 0x2a50930)
    edge(0x29c141c, "call", 0x2a50930)
    require(disp(0x2a50950) == 8 and disp(0x2a50959) == 16 and
            disp(0x2a5095d) == disp(0x2a50a7f) == disp(0x2a50bb1) == 40,
            "name pointer and length")
    require(imm(0x2a50a69) == imm(0x2a50b9b) == 0x1330 and
            disp(0x2a50a6e) == disp(0x2a50ba0) == 0xb00 and
            rip(0x2a50a84) == rip(0x2a50bb6) == 0x64e6a68, "DEX registry")
    edge(0x446af84, "je", 0x446afee)
    edge(0x446aff3, "je", 0x446b02a)
    require(disp(0x446afee) == 16 and imm(0x446afee) == 0 and
            disp(0x446aff5) == disp(0x446b007) == 8 and
            imm(0x446b00b) == imm(0x2a50a8f) == imm(0x2a50bc2) == imm(0x29753a8) == 0x1a2,
            "Main resolution and success")
    edge(0x2a50a95, "jne", 0x2a50c00)
    edge(0x2a50bc9, "jne", 0x2a50d34)
    for load, convert, divide in [(0x2a50a9b, 0x2a50aa3, 0x2a50aac),
                                  (0x2a50bcf, 0x2a50bd7, 0x2a50be0)]:
        require(disp(load) == 72 and code[convert].mnemonic == "cvtsi2sd" and
                code[convert].operands[1].size == 8 and disp(convert) == 0x4a8,
                "signed aggregate")
        require(code[divide].mnemonic == "divsd" and rip(divide) == 0x4599a0,
                "divide after converting")
    require(disp(0x44aed99) == disp(0x44aedac) == disp(0x44aede2) == disp(0x44aedf5)
            == disp(0x2a50aa3) and code[0x44aeda3].mnemonic == "sub"
            and code[0x44aedec].mnemonic == "add", "vault transfer aggregate")
    require(disp(0x2a50cb4) == disp(0x2a5124f) + 8 and
            disp(0x2a50deb) == disp(0x2a50f5d) + 8 and
            disp(0x2a50f8c) == disp(0x2a5124f), "result payload")
    edge(0x29753af, "jne", 0x29754bf)
    require(disp(0x2975341) == 0x78 and imm(0x29753bf) == 40 and
            disp(0x2975c0f) == disp(0x2f01492) == 8, "response tag and payload")
    edge(0x2f014a3, "call", 0x2efc6f0)
    edge(0x2efc741, "call", 0x2f15560)
    require(imm(0x2efc9d8) == 200 and rip(0x2f15592) == 0x6443be and
            imm(0x2f1559c) == 15, "HTTP 200 totalNetDeposit")
    require(imm(0x2f1557c) == ord("{") and imm(0x2f155cd) == ord("}") and
            imm(0x2ebfdcb) == ord(":") and imm(0x2edf9b5) == imm(0x2edf9db) == ord('"'),
            "quoted value")
    edge(0x2f155a1, "call", 0x2ebfd30)
    edge(0x2ebfdea, "jmp", 0x2edf980)
    require(rip(0x2edf995) == 0x64e5bd8 and rip(0x44a61f6) == 0x459898 and
            imm(0x44a6220) == ord("0") and imm(0x44a6236) == 0x302e and
            imm(0x44a625f) == 0x302e302d, "decimal template and trimming")


check_status(ops)
# Boundary expectations use the recovered order of binary64 operations.
for signed in [-122, 0, 1, -1, 17_000_000, 1_234_567, -(1 << 63), (1 << 63) - 1]:
    value = float(signed) / unit
    text = f"{value:.10f}".rstrip("0")
    if text.endswith("."):
        text += "0"
    report.append(f'{signed} {value.hex()} {{"totalNetDeposit":"{text}"}}')

for va, field in [(0x2976949, "disp"), (0x2968b84, "imm"), (0x2982765, "disp"),
                  (0x29796f0, "imm"), (0x29c141c, "imm"), (0x2a50959, "disp"),
                  (0x2a50a69, "imm"), (0x2a50bb6, "disp"), (0x446af84, "imm"),
                  (0x446aff3, "imm"), (0x446b00b, "imm"), (0x2a50a95, "imm"),
                  (0x2a50bc9, "imm"), (0x2a50aa3, "disp"), (0x2a50bd7, "disp"),
                  (0x2a50aac, "disp"), (0x2a50be0, "disp"), (0x44aedf5, "disp"),
                  (0x2a50cb4, "disp"), (0x29753bf, "imm"), (0x2f01492, "disp"),
                  (0x2efc9d8, "imm"), (0x2f15592, "disp"), (0x2edf9b5, "imm"),
                  (0x2edf995, "disp"), (0x44a6236, "imm")]:
    insn = ops[va]
    offset = getattr(insn, field + "_offset")
    require(offset > 0, "control field unavailable")
    altered = bytearray(insn.bytes)
    altered[offset] ^= 1
    replacement, = decoder.disasm(bytes(altered), va)
    try:
        check_status({**ops, va: replacement})
    except ValueError as error:
        report.append(f"rejected {va:#x} {altered.hex()} ({error})")
    else:
        raise ValueError(f"surviving control at {va:#x}")

print("\n".join(report))
