"""RE-005 certificate vector static replay."""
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


addresses = {0x2cd7d20: "decode_row_address", 0x2cd7830: "decode_row_tail",
             0x29357b0: "decode_certificate_row", 0x2cd7d90: "decode_limb_group"}
for va in [0x2e3c2e0, 0x232d270, *addresses]:
    body = read(".text", va, fde[va]-va)
    print("FDE", hex(va), hex(fde[va]))
    ins = list(md.disasm(body, va))
    assert sum(i.size for i in ins) == len(body)
    for i in ins:
        code[i.address] = i
        if va != 0x2e3c2e0 or 0x2e3c451 <= i.address <= 0x2e3c4b0:
            print(hex(i.address), i.bytes.hex(), (i.mnemonic+" "+i.op_str).rstrip())
    if va not in addresses:
        continue
    s = symbol(addresses[va])
    section = obj.get_section(s["st_shndx"])
    raw = section.data()
    assert s["st_value"] == 0 and s["st_size"] == len(raw)
    print(addresses[va], "object", len(raw), raw.hex(), "target", len(body))
    if va == 0x29357b0:
        assert [r.name for _,k,r,a in fields(section) if k == 9 and a == -4] == [
            symbol(addresses[t]).name for t in [0x2cd7d20, 0x2cd7830]]
    if va not in (0x2cd7d20, 0x2cd7830):
        continue
    assert len(raw) == len(body)
    placed = bytearray(raw)
    refs = list(fields(section))
    assert len(refs) == (2 if va == 0x2cd7830 else 0)
    for off, kind, ref, add in refs:
        assert kind == 4 and add == -4 and ref["st_shndx"] == symbol("decode_limb_group")["st_shndx"]
        assert ref["st_value"] == 0 and placed[off:off+4] == bytes(4)
        struct.pack_into("<i", placed, off, 0x2cd7d90 + add - va - off)
        print("PLT32", off, hex(0x2cd7d90))
    delta = [j for j in range(len(body)) if placed[j] != body[j]]
    print("raw", sum(a == b for a,b in zip(raw,body)), "placed", len(body)-len(delta), "diff", delta)
    if va == 0x2cd7d20:
        assert placed == body
        for j in range(len(body)):
            placed[j] ^= 1
            assert placed != body
            placed[j] ^= 1
        print("102 single low-bit changes rejected")
    else:
        assert delta and min(delta) >= 191 and max(delta) < 200

lea = code[0x2e3c451]
assert lea.op_str.startswith("rdx, [rip") and lea.address+lea.size+lea.disp == 0x29357b0
assert code[0x232d281].op_str == "r14, rdx" and code[0x232d3e7].op_str == "r14"
for site, dest in [(0x2e3c45e,0x232d270),(0x232d292,0x2cd7ac0),(0x29357c7,0x2cd7d20),
                   (0x293580f,0x2cd7830),(0x2cd7843,0x2cd7d90),(0x2cd7876,0x2cd7d90),
                   *((i,0x2cd7ac0) for i in (0x2cd7dee,0x2cd7e37,0x2cd7e7a,0x2cd7ec0))]:
    assert code[site].mnemonic == "call" and code[site].operands[0].imm == dest and dest in fde
print("10 direct edges and callback verified")
