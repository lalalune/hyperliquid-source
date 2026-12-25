"""RE-005 static row ordering and compaction."""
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

for va in (0x2e3c2e0, 0x26c75f0, 0x4f39140, 0x4fab020, 0x2318520):
    body = read(".text", va, fde[va]-va)
    print("FDE", hex(va), hex(fde[va]))
    ins = list(md.disasm(body, va))
    assert sum(i.size for i in ins) == len(body)
    for i in ins:
        code[i.address] = i
        if (va == 0x2e3c2e0 and not (0x2e3c451 <= i.address <= 0x2e3c4c8 or
                                      0x2e3c652 <= i.address <= 0x2e3c679)
                or va == 0x4fab020 and not (0x4fab1db <= i.address < 0x4fab242)):
            continue
        print(hex(i.address), i.bytes.hex(), (i.mnemonic+" "+i.op_str).rstrip())

elf = ELFFile(BytesIO(image))
dyn = elf.get_section_by_name(".dynsym")
for site, slot, target in [(0x2e3c673, 0x64e88d8, 0x4f39140),
                           (0x26c762e, 0x64dfb50, "memcmp"),
                           (0x4fab1ee, 0x64dfb50, "memcmp")]:
    op = code[site]
    assert op.address + op.size + op.disp == slot
    r, = [r for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
          if r["r_offset"] == slot]
    if target == "memcmp":
        assert r["r_info_type"] == 6 and dyn.get_symbol(r["r_info_sym"]).name == target
    else:
        assert r["r_info_type"] == 8 and r["r_addend"] == target
    print("slot", hex(slot), target)
for site, dest in [(0x2e3c45e,0x232d270),(0x2e3c4b0,0x2318520),
                   (0x2e3c663,0x26c75f0),(0x4f391e5,0x4fab020)]:
    assert code[site].mnemonic == "call" and code[site].operands[0].imm == dest

sym, = [s for s in symtab.iter_symbols() if "compact_certificate_rows" in s.name
        and s["st_info"]["type"] == "STT_FUNC"]
section = obj.get_section(sym["st_shndx"])
assert obj.get_section_by_name(".rela"+section.name) is None
raw = section.data()
assert len(raw) == sym["st_size"] == len(body) == 499 and sym["st_value"] == 0
print("object", raw.hex())
diff = [i for i,(a,b) in enumerate(zip(raw,body)) if a != b]
print("raw equal", len(body)-len(diff), "diff", diff)

def graph(buf):
    nodes = {i.address:i for i in md.disasm(buf,0)}
    assert sum(i.size for i in nodes.values()) == len(buf)
    pending = [0]
    ids = {}
    result = []
    while pending:
        pc = pending.pop(0)
        if pc in ids:
            continue
        ids[pc] = len(ids)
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
            edges = [] if i.mnemonic == "ret" else [fall]
        result.append((label, edges))
        pending.extend(edges)
    assert all(i.mnemonic == "nop" or pc in ids for pc,i in nodes.items())
    return [(label,[ids[e] for e in edges]) for label,edges in result]

g = graph(body)
assert graph(raw) == g
print("reachable instructions",len(g),"equal with branch destinations resolved")
for off in [0x24, 0x4e, 0xe4]:
    bad = bytearray(raw)
    bad[off] ^= 1
    try:
        changed = graph(bad)
    except (AssertionError, KeyError):
        continue
    assert changed != g
print("three corruptions rejected")
