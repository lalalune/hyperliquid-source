"""RE-012 Linux AMD64 #115. Decode only the CLI ranges used in the proof."""
from hashlib import sha256
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP, CS_OP_IMM
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records

target = ROOT / "artifacts/node/115/hl-node"
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def require(ok, message):
    if not ok:
        raise ValueError(message)


data = target.read_bytes()
require(sha256(data).hexdigest() == digest, "wrong node")
print("RE-012 #115", digest)
elf = ELFFile(target.open("rb"))


def read(va, size):
    offset, = elf.address_offsets(va, size)
    return data[offset:offset + size]


md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
ranges = {
    0x16300C0: 0x1630C90, 0x1630C90: 0x16352C2, 0x1637AE0: 0x16382B7,
    0x1638380: 0x16387F2, 0x1639750: 0x163A069, 0x163A4B0: 0x163A66C,
    0x166ABB0: 0x166ACCD,
}
frames = {row["start"]: row for row in eh_frame_records(data)[1] if row["start"] in ranges}
code = {}
for start, end in ranges.items():
    frame = frames[start]
    require(frame["end"] == end, "FDE extent")
    rows = list(md.disasm(read(start, end - start), start))
    require(sum(i.size for i in rows) == end - start, "partial decode")
    print(f'FDE {frame["fde"]:#x} [{start:#x},{end:#x}) instructions={len(rows)}')
    code.update((i.address, i) for i in rows)

# Require every direct branch of the short scanner to land on an instruction.
edges = 0
for va, i in code.items():
    if 0x16300C0 <= va < 0x1630C90 and i.group(CS_GRP_JUMP):
        require(i.operands[0].type == CS_OP_IMM, "indirect jump")
        dest = i.operands[0].imm
        require(0x16300C0 <= dest < 0x1630C90 and dest in code, "bad branch")
        edges += 1
print("short scanner direct branch targets checked", edges)

rela = elf.get_section_by_name(".rela.dyn").data()
slots = {0x64E1C40: 0x16300C0, 0x64E1C48: 0x1638380, 0x64E1B98: 0x166ABB0}
for slot, entry in slots.items():
    writers = [(info, add) for addr, info, add in struct.iter_unpack("<QQq", rela) if addr == slot]
    require(writers == [(8, entry)], "RELATIVE writer")
    print(f"RELATIVE {slot:#x} -> {entry:#x}")
for site, slot in [(0x163180C, 0x64E1C40), (0x16304B3, 0x64E1C48),
                   *[(v, 0x64E1B98) for v in (0x1630137, 0x16302EC, 0x163049F, 0x16304D0)]]:
    i = code[site]
    require(i.mnemonic == "call" and i.op_str.startswith("qword ptr [rip")
            and site + i.size + i.disp == slot, "slot xref")

settings = code[0x163A560].operands[1].imm
for index, shift, enabled in [(2, 18, 0), (38, 35, 0), (34, 8, 1), (33, 9, 1)]:
    base = 0x46D124
    case = base + struct.unpack("<i", read(base + index * 4, 4))[0]
    i = code[case]
    require(i.mnemonic == "shr" and i.operands[1].imm == shift
            and (settings >> shift) & 1 == enabled, "setting case")
    print(f"setting {index} -> {case:#x} bit {shift} default {enabled}")

for va in sorted(code):
    if va in (0x16300F0, 0x163010C, 0x1630132, 0x1630137, 0x163013F, 0x16302E7,
              0x16302EC, 0x16302F4, 0x1630316, 0x163032A, 0x163032D, 0x1630340,
              0x1630348, 0x163034A, 0x163035C, 0x1630403, 0x1630433, 0x1630477,
              0x1630480, 0x16305A4, 0x16305AE, 0x1630B51, 0x1630BA0, 0x1630BAD,
              0x163180C, 0x1631812, 0x1631836, 0x1631840, 0x1631843, 0x16331C6,
              0x1637C35, 0x1637EA5, 0x16384F5, 0x1638500, 0x1639C29, 0x1639C40,
              0x163A560, 0x166ABB7, 0x166ABBE, 0x166ABC5) or 0x1630482 <= va <= 0x16304F8:
        i = code[va]
        print(f"{va:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


def check_exit(raw):
    branch, = md.disasm(raw, 0x16304F8)
    require(branch.mnemonic == "jne" and branch.operands[0].imm == 0x1630B80,
            "display result no longer takes early return")


original = code[0x16304F8].bytes
check_exit(original)
changed = bytearray(original)
changed[1] ^= 1
try:
    check_exit(changed)
except ValueError as error:
    print("REJECT", original.hex(), "->", changed.hex(), error)
else:
    raise RuntimeError("accepted inverted branch")
