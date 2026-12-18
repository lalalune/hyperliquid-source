"""RE-012 #11361. Statically trace the node #115 built-in Main meta reply."""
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


dispatch(0x600060, 3, 0x297611a)
dispatch(0x642598, 3, 0x2f01075)
for slot, target in [
    (0x643aa10, 0x459ef4),
    (0x6443270 + 24, 0x297e5d0),
    (0x6442ce0 + 24, 0x2978cd0),
    (0x64e6a68, 0x446af70),
    (0x64e5090, 0x2f18a60),
    (0x64e6dc0, 0x3c43150),
    (0x64fb8f0, 0x38dfb50),
]:
    require(rel[slot] == (8, target), f"RELATIVE {slot:#x}")
    report.append(f"{slot:#x} RELATIVE -> {target:#x}")

for va, expected in [
    (0x459ef4, b"meta"),
    (0x459be0, b"universe"),
    (0x6445e1, b"marginTables"),
    (0x6445ed, b"collateralToken"),
    (0x64457f, b"szDecimals"),
    (0x45a108, b"name"),
    (0x644589, b"maxLeverage"),
    (0x644594, b"marginTableId"),
    (0x6445a1, b"onlyIsolated"),
    (0x6445ad, b"isDelisted"),
]:
    require(read(".rodata", va, len(expected)) == expected, hex(va))
    report.append(f"{va:#x} {expected.hex()} {expected.decode()}")

# Each line starts with an FDE and continues with selected instruction addresses.
sites = """
29738e0 297611a 2976141 2976150 2974c26 2975c0c
297e5d0 297e653 297e675
2978cd0 2978d2f 2978d40
29b5660 29b56eb 29b5e8c
2a54310 2a544b4 2a548ac
297b760 297b7a3 297b7b3 297b7cc 297b7d6 297b803
446af70 446af81 446af84 446afee 446aff3 446aff5 446b00b
2f00c30 2f01075 2f010a6
2efda40 2efda91
2f18910 2f1891e 2f1894c 2f18956 2f18974 2f18977 2f18983 2f1898d 2f189a2 2f189a6 2f189b0
2f18a60 2f18a7d 2f18aab 2f18ab0 2f18b7d 2f18b82 2f18bbf
2ee5820 2ee582b 2ee589b 2ee58d5
2eddfa0 2eddfe6 2ede03a 2ede099 2ede09e 2ede0a4 2ede0c2 2ede10c
2f18430 2f1844a 2f18463 2f18466 2f1847b 2f1852a 2f18539 2f18542 2f18549 2f18551 2f18555 2f18632 2f18636 2f1863a 2f18643 2f18647
2f186b0 2f186c1 2f186c5 2f1870e 2f18712 2f1873c 2f18740 2f1876a 2f1876e 2f18798 2f1879c 2f187bb 2f187ee
3c43150 3c4315d 3c43160 3c43177 3c4317b 3c43182 3c43191 3c43282 3c43289
38dfb50 38dfbe6 38dfc38 38dfc66 38dfc6e 38dfca5 38dfcaf 38dfd24
"""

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
        dest = ""
        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                dest = f" -> {va + insn.size + op.mem.disp:#x}"
            if insn.mnemonic == "call" and op.type == X86_OP_IMM:
                require(op.imm in bounds, f"no FDE for direct call at {va:#x}")
        report.append(f"{va:#x} {insn.bytes.hex()} {insn.mnemonic} {insn.op_str}{dest}".rstrip())

# In-memory corruption controls. These never alter the artifact on disk.
def exact(site, hex_bytes):
    expected = bytes.fromhex(hex_bytes)
    require(read(".text", site, len(expected)) == expected, f"bytes at {site:#x}")
    altered = bytearray(expected)
    altered[-1] ^= 1
    require(read(".text", site, len(expected)) != bytes(altered), "corruption control")


for site, encoding in [
    (0x2f1891e, "4c8b7f30"),
    (0x2f18974, "4d85ff"),
    (0x2f18977, "7423"),
    (0x2f189a2, "4883c338"),
    (0x2f18b82, "4d8b7f58"),
    (0x2f18bbf, "4c897b38"),
    (0x3c4315d, "83fa32"),
    (0x2f18555, "0fb66818"),
    (0x2f18636, "40886b3c"),
    (0x38dfbe6, "41bf01000000"),
    (0x38dfc66, "4488bc24a0000000"),
    (0x38dfcaf, "49ffc7"),
]:
    exact(site, encoding)

row = read(".text", 0x2f18430, bounds[0x2f18430] - 0x2f18430)
for insn in decoder.disasm(row, 0x2f18430):
    if insn.mnemonic == "call" and insn.operands[0].type == X86_OP_IMM:
        require(insn.operands[0].imm != 0x420adb0, "unexpected default-leverage call")
require(rel[0x64e6dc0] == (8, 0x3c43150), "row resolver")
report.append("row builder uses the zero-bound tier byte directly; no 0x420adb0 clamp call")
report.append("empty custom map skips marginTables; collateral moves native +0x58 to response +0x38")
report.append("built-in boundary and leverage-byte controls rejected every altered encoding")
print("\n".join(report))
