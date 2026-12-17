"""Run from repository root after build.sh. Only the locally built probe runs."""
import csv
import hashlib
import re
import struct
import sys
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    sys.exit("run without -O")

sha = lambda data: hashlib.sha256(data).hexdigest()
elf = Path("artifacts/node/115/hl-node").read_bytes()
assert sha(elf) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", sha(elf), "capstone", cs.__version__)
source = Path("src/node115-db/vendor/alloy-eip2930-0.2.4/src/lib.rs").read_bytes()
print("candidate lib.rs", sha(source))
line = source.splitlines()[18]
assert line[53:].startswith(b"RlpDecodable") and line[67:].startswith(b"RlpEncodable")
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
rel = {a: v for a, t, v in struct.iter_unpack("<QQq", elf[0x6be8:0x16a8b0]) if t == 8}
prefix = b"/home/ubuntu/hl/code_Mainnet/z_vendor/"
path = prefix + b"alloy-eip2930/src/lib.rs"
assert elf.count(path) == 1 and elf.index(path) == 0x44e296
records = {a for a, v in rel.items() if v == elf.index(path)}
assert len(records) == 8

def location(a):
    n, row, col = struct.unpack_from("<QII", elf, a - 0x2000 + 8)
    name = elf[rel[a]:rel[a]+n]
    assert name.startswith(prefix)
    return name[len(prefix):].decode(), row, col

def rip(i):
    op = i.operands[-1]
    assert op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
    return i.address + i.size + op.mem.disp

with open("work/index/node-115-fde.tsv") as f:
    index = {int(r["start_va"], 16): r for r in csv.DictReader(f, delimiter="\t")}

def body(a):
    row = index[a]
    f = int(row["fde_va"], 16)
    delta, n = struct.unpack_from("<iI", elf, f + 8)
    assert f + 8 + delta == a and a + n == int(row["end_va"], 16)
    code = elf[a-4096:a-4096+n]
    ins = list(md.disasm(code, a))
    assert sum(i.size for i in ins) == n
    return ins

for helper, verb in [(0x1681da0, "add"), (0x1681e40, "subtract")]:
    msg = rip(body(helper)[3])
    assert elf.startswith(f"attempt to {verb} with overflow".encode(), msg)
    print(hex(helper), hex(msg), verb, "overflow")

groups = [
    (7702, 0x1428460, 0x1428d10, 0x1429e20),
    (4844, 0x142aee0, 0x142b800, 0x142c9b0),
    (1559, 0x142d420, 0x142dc20, 0x142e900),
    (2930, 0x142faa0, 0x14301f0, 0x1430990),
]
seen = set()
for tx, *starts in groups:
    for k, a in enumerate(starts):
        ins = body(a)
        hits = []
        for i, j in zip(ins, ins[1:]):
            if i.mnemonic != "lea" or not i.op_str.startswith("rdi, [rip"):
                continue
            loc = rip(i)
            if loc not in records and not (k == 1 and j.mnemonic == "call" and
                                           j.op_str.startswith("qword ptr [rip") and
                                           rip(j) == 0x64df520):
                continue
            assert j.mnemonic == "call"
            slot = rip(j)
            assert rel[slot] == (0x1681e40 if k == 2 else 0x1681da0)
            name, row, col = location(loc)
            edges = [hex(b.address) for b in ins if b.mnemonic.startswith("j")
                     and b.operands[0].type == cs.CS_OP_IMM and b.operands[0].imm == i.address]
            print(hex(a), hex(i.address), hex(loc), name, row, col, hex(slot), "edges", *edges)
            if loc in records:
                assert edges and (row, col) == (15, 54 if k == 2 else 68)
                hits.append(loc)
                seen.add(loc)
            elif name.startswith("alloy-consensus/"):
                assert name.endswith(f"/eip{tx}.rs")
        assert len(hits) == 1
        if k == 0:
            enc = hits[0]
        else:
            assert hits[0] == enc + (24 if k == 2 else 0)
assert seen == records

obj, = Path("work/eip2930-probe/target/release/deps").glob("eip2930_probe-*.o")
with obj.open("rb") as f:
    e = ELFFile(f)
    probe = e.get_section_by_name(".text.list_length").data()
    refs = e.get_section_by_name(".rela.text.list_length")
    symbols = e.get_section(refs["sh_link"])
    relocations = list(refs.iter_relocations())
    assert len(relocations) == 6
    for i, (exit_pc, expected_coord) in enumerate([
        (0x11c, (19, 68)), (0x129, (443, 9)), (0x136, (388, 5))
    ]):
        first, panic = relocations[2*i:2*i+2]
        assert first["r_offset"] == exit_pc + 3 and panic["r_offset"] == exit_pc + 9
        assert "panic_const_add_overflow" in symbols.get_symbol(panic["r_info_sym"]).name
        section = symbols.get_symbol(first["r_info_sym"])["st_shndx"]
        coord = struct.unpack_from("<II", e.get_section(section).data(), 16)
        assert coord == expected_coord
        print("probe add overflow", hex(exit_pc), coord)

# Fixed bijection over live loop registers, retaining operand widths.
regs = dict(zip("r10 rsi r11 rbx r9 r14 r14d r9d r10d r8 rcx rdi rdx edx".split(),
                "r11 rdi rbx r14 r10 r15 r15d r10d r11d r9 rdx r8 rsi esi".split()))
def loop(code, start, exits, rename):
    result = []
    for i in md.disasm(code, start):
        arg = i.op_str
        if i.mnemonic.startswith("j"):
            dest = i.operands[0].imm
            arg = exits.get(dest, dest - start)
        elif rename:
            arg = re.sub(r"\b\w+\b", lambda m: regs.get(m[0], m[0]), arg)
        result.append((i.mnemonic, arg))
    return result

target = elf[0x14303a0-4096:0x1430467-4096]
built = probe[0x40:0x107]
expected = loop(built, 0x40, {0x11c:"item", 0x129:"sum", 0x136:"list"}, True)
def compare(data):
    actual = loop(data, 0x14303a0, {0x1430489:"item", 0x1430496:"sum", 0x14304a3:"list"}, False)
    assert len(data) == len(built) == 199
    assert actual == expected, [(x,y) for x,y in zip(actual,expected) if x != y]

compare(target)
print("loop", sha(target), sha(built), len(expected), "instructions", sum(x != y for x,y in zip(target,built)), "raw differences")
bad = bytearray(target)
bad[0x1430439 - 0x14303a0] ^= 1
try:
    compare(bad)
except AssertionError:
    print("rejected corrupt item stride 48 -> 49")
else:
    sys.exit("accepted corrupt stride")
