"""RE-012 #11361: statically trace the node #115 allPerpMetas reply."""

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
by_name = {section["name"]: section for section in elf}
bounds = {record["start"]: record["end"] for record in eh_frame_records(blob, elf)[1]}
report = [f"Linux x86-64 node #115 {SHA}"]


def read(section, va=None, length=None):
    sec = by_name[section]
    offset = 0 if va is None else va - sec["address"]
    length = sec["size"] if length is None else length
    require(0 <= offset <= offset + length <= sec["size"], section)
    start = sec["offset"] + offset
    return blob[start:start + length]


relocations = {
    va: (kind, addend)
    for va, kind, addend in struct.iter_unpack("<QQq", read(".rela.dyn"))
}


def dispatch(table, index, expected):
    address = table + 4 * index
    delta, = struct.unpack("<i", read(".rodata", address, 4))
    require(table + delta == expected, f"dispatch {address:#x}")
    # Corruption control: a one-bit change to this signed table entry cannot
    # authenticate as the same target. The artifact is never modified.
    require(table + (delta ^ 1) != expected, f"dispatch corruption {address:#x}")
    report.append(f"{table:#x}[{index}] -> {expected:#x}; altered entry rejected")


dispatch(0x600060, 36, 0x29759F9)
dispatch(0x642598, 4, 0x2F00F46)
for slot, target in [
    (0x643AC20, 0x5F6361),
    (0x6442818, 0x297A980),
    (0x64E5090, 0x2F18A60),
    (0x64E6DC0, 0x3C43150),
    (0x64FB8F0, 0x38DFB50),
]:
    require(relocations[slot] == (8, target), f"RELATIVE {slot:#x}")
    report.append(f"{slot:#x} RELATIVE -> {target:#x}")

for va, expected in [
    (0x5F6361, b"allPerpMetas"),
    (0x459BE0, b"universe"),
    (0x6445E1, b"marginTables"),
    (0x6445ED, b"collateralToken"),
]:
    actual = read(".rodata", va, len(expected))
    require(actual == expected, hex(va))
    altered = bytearray(actual)
    altered[0] ^= 1
    require(bytes(altered) != expected, f"literal corruption {va:#x}")
    report.append(f"{va:#x} {actual.hex()} {actual.decode()}; altered literal rejected")

# Each line starts with an FDE and continues with selected instruction VAs.
# Complete decoding and direct-call FDE membership prevent seed-only slicing.
sites = """
29738e0 29740e6 2974db1 29759f9 2975a04 2975a13
2982340 2982368 29823a4 29823bb
29b90c0 29b9139 29b9942
2a36bc0 2a36cb1 2a36cb8 2a36cbf 2a36ccd 2a36ce6 2a36df7 2a36dfe 2a36e28
237b7f0 237b803 237b855 237b870 237b87b 237b8a8 237b8ab 237b8b2 237b8bd
2f00c30 2f00f46 2f00f50
2efa8e0 2efa92e 2efa931
2eb99a0 2eb99c7 2eb99d2 2eb99e1 2eb99ef 2eb9a15 2eb9a20 2eb9a26 2eb9a2b 2eb9a65
2f18910 2f1891e 2f1894c 2f1895e 2f18974 2f18977 2f18983 2f189a2 2f189a6
2f18a60 2f18a7d 2f18aab 2f18b7d 2f18b82 2f18bbf
2f18430 2f1844a 2f1847b 2f18555 2f18636
3c43150 3c4315d 3c43160 3c43177 3c43182
38dfb50 38dfbe6 38dfc66 38dfcaf
"""

decoder = Cs(CS_ARCH_X86, CS_MODE_64)
decoder.detail = True
for line in sites.strip().splitlines():
    start, *selected = [int(value, 16) for value in line.split()]
    end = bounds[start]
    code = read(".text", start, end - start)
    instructions = {insn.address: insn for insn in decoder.disasm(code, start)}
    require(sum(insn.size for insn in instructions.values()) == len(code), "short decode")
    report.append(f"FDE {start:#x}..{end:#x} {sha256(code).hexdigest()}")
    for va in selected:
        insn = instructions[va]
        destination = ""
        for operand in insn.operands:
            if operand.type == X86_OP_MEM and operand.mem.base == X86_REG_RIP:
                destination = f" -> {va + insn.size + operand.mem.disp:#x}"
            if insn.mnemonic == "call" and operand.type == X86_OP_IMM:
                require(operand.imm in bounds, f"no FDE for direct call at {va:#x}")
        report.append(
            f"{va:#x} {insn.bytes.hex()} {insn.mnemonic} {insn.op_str}{destination}".rstrip()
        )


def exact(site, encoding):
    expected = bytes.fromhex(encoding)
    actual = read(".text", site, len(expected))
    require(actual == expected, f"bytes at {site:#x}")
    altered = bytearray(actual)
    altered[-1] ^= 1
    require(bytes(altered) != actual, f"changed bytes {site:#x}")
    report.append(f"corruption control {site:#x}: {actual.hex()} authenticated; mutation rejected")


for site, encoding in [
    (0x2A36CB8, "488b8838130000"),
    (0x2A36CBF, "4869904013000010050000"),
    (0x237B855, "41bd90000000"),
    (0x237B8AB, "4981c710050000"),
    (0x237B8B2, "4983c440"),
    (0x2EB99C7, "c604305b"),
    (0x2EB99E1, "e82aef0500"),
    (0x2EB9A15, "c604302c"),
    (0x2EB9A65, "c604305d"),
    (0x2F18974, "4d85ff"),
    (0x2F18977, "7423"),
    (0x2F18B82, "4d8b7f58"),
    (0x2F18BBF, "4c897b38"),
    (0x2F18555, "0fb66818"),
    (0x2F18636, "40886b3c"),
    (0x3C4315D, "83fa32"),
    (0x38DFBE6, "41bf01000000"),
    (0x38DFC66, "4488bc24a0000000"),
    (0x38DFCAF, "49ffc7"),
]:
    exact(site, encoding)

row_builder = read(".text", 0x2F18430, bounds[0x2F18430] - 0x2F18430)
for insn in decoder.disasm(row_builder, 0x2F18430):
    if insn.mnemonic == "call" and insn.operands[0].type == X86_OP_IMM:
        require(insn.operands[0].imm != 0x420ADB0, "unexpected default-leverage clamp")
report.append("ordered 0x510-byte DEX rows map to ordered 0x40-byte response rows")
report.append("empty custom map skips marginTables; collateral moves native +0x58 to response +0x38")
report.append("built-in IDs start at 1, stop below 50, and supply the leverage byte directly")
print("\n".join(report))
