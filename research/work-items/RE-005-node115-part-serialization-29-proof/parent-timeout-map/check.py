"""RE-005 timeout parent static replay."""
import hashlib
import struct
import sys
from pathlib import Path

import capstone

sys.path.insert(0, "tools")
from elf_index import sections
from fde_extents import fde_extents

image = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(image).hexdigest()
if not __debug__ or digest != "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301":
    sys.exit("wrong image or assertions disabled")
print(digest, "capstone", capstone.__version__)
sec = {s["name"]: s for s in sections(image)}


def read(name, va, n):
    s = sec[name]
    i = va - s["address"]
    assert 0 <= i <= s["size"] - n
    start = s["offset"] + i
    return image[start:start+n]


fde = {r["start"]: r["end"] for r in fde_extents(image)[1]}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
code = {}
from elftools.elf.elffile import ELFFile
from io import BytesIO

obj = ELFFile(BytesIO(Path(sys.argv[1]).read_bytes()))
symtab = obj.get_section_by_name(".symtab")
def symbol(key):
    s, = [s for s in symtab.iter_symbols() if key in s.name and s["st_info"]["type"] == "STT_FUNC"]
    return s


def fields(section):
    rs = obj.get_section_by_name(".rela" + section.name)
    if rs:
        for r in rs.iter_relocations():
            yield r["r_offset"], r["r_info_type"], symtab.get_symbol(r["r_info_sym"]), r["r_addend"]


for va in (0x2e3c6c0,0x232c8a0,0x2935960,0x26ca5e0,0x4f3ada0,0x4fa2c00,0x2319ad0):
    body = read(".text", va, fde[va]-va)
    print("FDE", hex(va), hex(fde[va]), hashlib.sha256(body).hexdigest())
    ins = list(md.disasm(body, va))
    assert sum(i.size for i in ins) == len(body)
    for i in ins:
        code[i.address] = i
        if (va in (0x232c8a0,0x2935960,0x2319ad0) or
            0x2e3c7d9 <= i.address <= 0x2e3c88f or 0x2e3c99d <= i.address <= 0x2e3c9c1 or
            0x2e3cadb <= i.address <= 0x2e3cb06 or 0x26ca616 <= i.address <= 0x26ca6a1 or
            i.address == 0x4f3ae3e or 0x4fa2de8 <= i.address <= 0x4fa2df6):
            print(hex(i.address), i.bytes.hex(), (i.mnemonic+" "+i.op_str).rstrip())

for site,dst in [(0x2e3c7e8,0x232c8a0),(0x232c8c2,0x2cd7ac0),(0x2935977,0x2cd7d20),
                 (0x29359b0,0x2cd7ac0),(0x29359cb,0x2cd7830),(0x2e3c83f,0x2319ad0),
                 (0x2e3c888,0x23a49e0),(0x2e3c9bc,0x24d9a40),(0x2e3caee,0x26ca5e0),
                 (0x4f3ae3e,0x4fa2c00)]:
    assert code[site].mnemonic == "call" and code[site].operands[0].imm == dst
op = code[0x2e3c7d9]
assert op.address+op.size+op.disp == 0x2935960 and op.op_str.startswith("rdx,")
assert code[0x232c8b1].op_str == "r14, rdx" and code[0x232ca19].op_str == "r14"
assert code[0x232c8e1].operands[1].imm == code[0x232c9fc].operands[1].imm == 104
assert code[0x232c93c].operands[1].imm == (1<<20)//104
assert code[0x2e3c856].operands[1].imm == 64
assert code[0x2e3c85a].mnemonic == "jbe" and code[0x2e3c85a].operands[0].imm == 0x2e3c99d
elf = ELFFile(BytesIO(image))
slots = {r["r_offset"]:r for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
         if r["r_offset"] in (0x64e88e0,0x64dfb50)}
for site,slot in [(0x2e3cb00,0x64e88e0),(0x26ca616,0x64dfb50),(0x4fa2df0,0x64dfb50)]:
    i = code[site]
    assert site+i.size+i.disp == slot
    r = slots[slot]
    if slot == 0x64e88e0:
        assert r["r_info_type"] == 8 and r["r_addend"] == 0x4f3ada0
    else:
        assert r["r_info_type"] == 6 and elf.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == "memcmp"
    print("slot",hex(slot),"memcmp" if slot == 0x64dfb50 else "0x4f3ada0")

for key, expected in [("decode_through_parent",["decode_timed_row","decode_vec_with","compact_timed_rows"]),
                      ("decode_timed_row",["decode_row_address","u64$u20$as","decode_row_tail"])]:
    sec_obj = obj.get_section(symbol(key)["st_shndx"])
    hits = []
    for offset,kind,s,addend in fields(sec_obj):
        name = s.name or obj.get_section(s["st_shndx"]).name
        for wanted in expected:
            if wanted in name:
                hits.append(wanted)
                print(key,hex(offset),kind,addend,name)
    assert hits == expected
    if key == "decode_timed_row":
        print("row object",len(sec_obj.data()),sec_obj.data().hex())

section = obj.get_section(symbol("compact_timed_rows")["st_shndx"])
assert not list(fields(section))
raw = section.data()
assert len(body) == 639 and len(raw) == 551
print("compactor object",raw.hex())
diff = [i for i,(a,b) in enumerate(zip(body,raw)) if a!=b]
print("raw equal at same offset",len(raw)-len(diff),"diff",diff,"target extra",len(body)-len(raw))

# Symbolic byte origins across the two disjoint rows. Check each memory
# operation and require every destination byte to have the expected source.
def movement(nodes, start, end, swap):
    base = {"rsi":0, "r8":208 if swap else 104}
    memory = list(range(208))
    regs = {}
    pc = start
    while pc < end:
        i = nodes[pc]
        assert i.mnemonic in ("mov","movdqu","movups")
        dest,src = i.operands
        assert dest.size == src.size and dest.size in (8,16)
        def index(x):
            assert x.type == capstone.CS_OP_MEM and not x.mem.index and not x.mem.segment
            n = base[i.reg_name(x.mem.base)] + x.mem.disp
            assert 0 <= n <= 208-x.size
            return n
        if dest.type == capstone.CS_OP_REG:
            n = index(src)
            regs[dest.reg] = memory[n:n+src.size]
        else:
            n = index(dest)
            assert src.type == capstone.CS_OP_REG and len(regs[src.reg]) == dest.size
            memory[n:n+dest.size] = regs[src.reg]
        pc += i.size
    assert pc == end and memory == list(range(104,208) if swap else range(104))+list(range(104))
    return ("swap" if swap else "copy", [end])
def graph(buf):
    nodes = {i.address:i for i in md.disasm(buf,0)}
    assert sum(i.size for i in nodes.values()) == len(buf)
    blocks = ({0x110:(0x152,False),0x19f:(0x26d,True)} if len(buf)==639 else {0x110:(0x18a,True),0x1d4:(0x212,False)})
    covered = set()
    pending = [0]
    ids = {}
    result = []
    while pending:
        pc = pending.pop(0)
        if pc in ids:
            continue
        ids[pc] = len(ids)
        if pc in blocks:
            end,swap = blocks[pc]
            result.append(movement(nodes,pc,end,swap))
            covered.update(range(pc,end))
            pending.append(end)
            continue
        i = nodes[pc]
        fall = pc + i.size
        if i.mnemonic in ("je","jne"):
            # Order successors by ZF set, ZF clear.
            edges = [i.operands[0].imm, fall]
            if i.mnemonic == "jne":
                edges.reverse()
            label = "zf"
        elif i.mnemonic in ("jb","jmp"):
            label = i.mnemonic
            edges = [i.operands[0].imm] + ([fall] if label == "jb" else [])
        else:
            assert not i.group(capstone.CS_GRP_JUMP) and i.mnemonic != "call"
            label = i.bytes.hex()
            if i.mnemonic in ("movups","movdqu"):
                label = ("unaligned128",i.op_str)
            edges = [] if i.mnemonic == "ret" else [fall]
        result.append((label, edges))
        pending.extend(edges)
    assert all(i.mnemonic == "nop" or pc in ids or pc in covered for pc,i in nodes.items())
    return [(label,[ids[e] for e in edges]) for label,edges in result]

g = graph(body)
assert graph(raw) == g
print("normalized nodes",len(g),"equal with branch destinations resolved")
for off in [0x24, 0x4e, 0xe4, 0x117, 0x1db]:
    bad = bytearray(raw)
    bad[off] ^= 1
    try:
        changed = graph(bad)
    except (AssertionError, KeyError):
        continue
    assert changed != g
print("five corruptions rejected")
