"""RE-005 static optional QC comparison."""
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


def dump(start, data):
    ins = list(md.disasm(data, start))
    assert sum(i.size for i in ins) == len(data)
    for i in ins:
        print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    return {i.address: i for i in ins}


for va, end in [(0x232b370, 0x232b4d2), (0x2cdc130, 0x2cdc7d1), (0x2e3c2e0, 0x2e3c6b9)]:
    assert fde[va] == end
    print("FDE", hex(va), hex(end))
va = 0x232b370
target = read(".text", va, fde[va]-va)
ins = dump(va, target)
caller = dump(0x2cdc513, read(".text", 0x2cdc513, 0x74))
assert caller[0x2cdc513].operands[0].imm == va
fn = symbol("decode_optional_qc")
section = obj.get_section(fn["st_shndx"])
compiled = section.data()
assert len(compiled) == fn["st_size"]
print("object")
body = dump(0, compiled)
rel = list(fields(section))
assert len(rel) == 3
for offset, kind, sym, addend in rel:
    print("relocation", hex(offset), kind, sym.name, addend)
    assert addend == -4
    op, = [i for i in body.values() if i.address+i.disp_offset == offset and i.disp_size == 4]
    assert op.mnemonic == ("call" if kind == 9 else "lea")
assert [r[1] for r in rel] == [9, 2, 2]
assert rel[0][2].name == symbol("decode_qc17").name
print("raw equal at same offset", sum(x==y for x,y in zip(compiled,target)), len(compiled), len(target))
assert [i.mnemonic for i in body.values() if i.group(capstone.CS_GRP_JUMP)] == [
    i.mnemonic for i in ins.values() if i.group(capstone.CS_GRP_JUMP) and i.mnemonic != "jmp"]


def verify(raw):
    inst = {i.address:i for i in md.disasm(raw,va)}
    assert inst[0x232b3e6].operands[0].imm == 0x2e3c2e0
    for (addr, size), (_, _, sym, _) in zip([(0x232b449,48),(0x232b466,16)], rel[1:]):
        i = inst[addr]
        dest = i.address+i.size+i.disp
        off = sym["st_value"]
        local = obj.get_section(sym["st_shndx"]).data()[off:off+size]
        assert local == read(".rodata", dest, size)
        yield hex(dest), local.hex()


print("equal data", list(verify(target)))
for addr in (0x232b3e6, 0x232b449, 0x232b466):
    bad = bytearray(target)
    bad[addr-va+ins[addr].size-4] ^= 1
    try:
        list(verify(bad))
    except AssertionError:
        print("rejected changed displacement", hex(addr))
    else:
        sys.exit("control escaped")
