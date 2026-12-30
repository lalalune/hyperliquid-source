"""Trace the #115 delegatorSummary result from the guard to its decimal writer."""
import hashlib
import struct
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_REG_RIP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def require(ok, message):
    if not ok:
        raise ValueError(message)


data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
require(hashlib.sha256(data).hexdigest() == SHA, "wrong node")
elf = sections(data)
by_name = {s["name"]: s for s in elf}
text = by_name[".text"]
rela = by_name[".rela.dyn"]
slots = {off: add for off, kind, add in struct.iter_unpack(
    "<QQq", data[rela["offset"]:rela["offset"] + rela["size"]]) if kind == 8}
bounds = {r["start"]: r["end"] for r in eh_frame_records(data, elf)[1]}
decoder = Cs(CS_ARCH_X86, CS_MODE_64)
decoder.detail = True
ops = {}
rows = []
for first, end in [(0x2a5a490, 0x2a5ac45), (0x3c3ae00, 0x3c3b2ae),
                   (0x4221a90, 0x4221c9b), (0x2f00c30, 0x2f018b9),
                   (0x2ef4290, 0x2ef463b), (0x2ed8270, 0x2ed83bf)]:
    require(bounds[first] == end, f"FDE {first:#x}")
    offset = text["offset"] + first - text["address"]
    body = data[offset:offset + end - first]
    insns = list(decoder.disasm(body, first))
    require(sum(i.size for i in insns) == len(body), "incomplete decode")
    rows.append(f"FDE {first:#x}..{end:#x} {hashlib.sha256(body).hexdigest()}")
    ops.update((i.address, i) for i in insns)


def at(va, mnemonic):
    ins = ops[va]
    require(ins.mnemonic == mnemonic, hex(va))
    rows.append(f"{va:#x} {ins.bytes.hex()} {ins.mnemonic} {ins.op_str}".rstrip())
    return ins


def rip(va, mnemonic):
    ins = at(va, mnemonic)
    mem = ins.operands[-1].mem
    require(mem.base == X86_REG_RIP, "expected RIP-relative")
    return ins.address + ins.size + mem.disp


def rodata(va, fmt):
    ro = by_name[".rodata"]
    return struct.unpack_from(fmt, data, ro["offset"] + va - ro["address"])


for site in (0x2a5a5f4, 0x2a5a7b0):
    require(slots[rip(site, "call")] == 0x3c3ae00, "staking query")
require(slots[rip(0x3c3b256, "call")] == 0x4221a90, "delegated total")
for va, op in [(0x3c3ae21,"lea"), (0x3c3af78,"movups"), (0x3c3af8c,"mov"),
               (0x3c3b23f,"xor"), (0x3c3b241,"sub"), (0x3c3b245,"cmovb"),
               (0x3c3b25c,"mov"), (0x3c3b25f,"mov"), (0x3c3b263,"movaps"),
               (0x3c3b268,"movups"), (0x2a5a5b8,"cmp"), (0x2a5a5bf,"jne"),
               (0x2a5a5c5,"mov"), (0x2a5a5cc,"lea"), (0x2a5a607,"movdqa"),
               (0x2a5a60d,"mov"), (0x2a5a619,"imul"), (0x2a5a649,"movzx"),
               (0x2a5a659,"movsd"), (0x2a5a66e,"movsd"), (0x2a5a67f,"divsd"),
               (0x2a5a68d,"divpd"), (0x2a5a86f,"xorpd"), (0x2a5a886,"xor")]:
    at(va,op)
scale = rip(0x2a5a652,"lea")
require(scale == 0x7cab68 and rodata(scale, "<25d") == tuple(float(10**i) for i in range(25)), "token scale")
table = rip(0x2f00c52,"lea")
require(table + rodata(table + 4 * (30 - 2), "<i")[0] == 0x2f0145e, "ready tag")
at(0x2f0145e, "movups")
at(0x2f01463, "movups")
for site, dest in [(0x2f01477,0x2ef4290), (0x2ef42e1,0x2ed8270)]:
    require(at(site, "call").operands[0].imm == dest, "summary dispatch")
report = "\n".join(rows) + "\n"
if sys.argv[1:] == ["--record"]:
    (HERE / "instructions.txt").write_text(report, encoding="utf-8")
else:
    require(report == (HERE / "instructions.txt").read_text(encoding="utf-8"), "instruction evidence changed")
print(f"{SHA}: six FDEs, 25 scales, three indirect and two direct calls matched")
