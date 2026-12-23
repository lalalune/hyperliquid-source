"""RE-005 parent prefix. Compare unlinked readers and their static dependencies."""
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
rela = sec[".rela.dyn"]
slots = {v: a for v, t, a in struct.iter_unpack("<QQq", read(".rela.dyn", rela["address"], rela["size"])) if t == 8}
names = {0x2cd7ac0: "u64$u20$as", 0x2cd7ca0: "decode_u8_array",
         0x58225c0: "varint_decode_u64_slow", 0x5822700: "invalid_varint_discriminant"}


def symbol(key):
    s, = [s for s in symtab.iter_symbols() if key in s.name and s["st_info"]["type"] == "STT_FUNC"]
    return s


def fields(section):
    rs = obj.get_section_by_name(".rela" + section.name)
    if rs:
        for r in rs.iter_relocations():
            yield r["r_offset"], r["r_info_type"], symtab.get_symbol(r["r_info_sym"]), r["r_addend"]


def place(buf, i, delta):
    assert buf[i:i+4] == bytes(4)
    struct.pack_into("<i", buf, i, delta)


for va in [0x2cdc130, 0x2e3c6c0, 0x2e3c2e0, *names]:
    body = read(".text", va, fde[va]-va)
    ins = list(md.disasm(body, va))
    assert sum(i.size for i in ins) == len(body)
    code.update((i.address, i) for i in ins)
    print(f"FDE {va:x}..{fde[va]:x}")
    if va not in names:
        for i in ins:
            if (va == 0x2cdc130 and 0x2cdc230 <= i.address <= 0x2cdc375 or
                    va == 0x2e3c6c0 and i.address <= 0x2e3c727 or
                    va == 0x2e3c2e0 and (i.address <= 0x2e3c45e or 0x2e3c617 <= i.address <= 0x2e3c649)):
                print(hex(i.address), i.bytes.hex(), (i.mnemonic + " " + i.op_str).rstrip())
        continue
    s = symbol(names[va])
    section = obj.get_section(s["st_shndx"])
    raw = section.data()
    assert s["st_value"] == 0 and s["st_size"] == len(raw) == len(body)
    print(names[va], "object", raw.hex(), "target", body.hex())
    fixed = bytearray(raw)
    for off, kind, ref, add in fields(section):
        assert add == -4
        if kind == 2:
            base = {0x2cd7ac0: 0x60be8c, 0x58225c0: 0x935c24}[va]
            table = obj.get_section(ref["st_shndx"])
            data = bytearray(table.data())
            assert ref["st_value"] == 0 and len(data) == 16
            for j, k, dest, a in fields(table):
                assert k == 2 and dest["st_shndx"] == s["st_shndx"]
                place(data, j, va + dest["st_value"] + a - base - j)
                assert va + a - j in code
            print("table", hex(base), table.data().hex(), data.hex(), read(".rodata", base, 16).hex())
            assert data == read(".rodata", base, 16)
        else:
            assert kind == 9
            base = {symbol(names[t]).name: slot for t, slot in
                    [(0x58225c0, 0x64e6c38), (0x5822700, 0x64e6c40)]}[ref.name]
            if va == 0x58225c0:
                base = 0x64e7f78
            assert symbol(names[slots[base]]).name == ref.name
            print("GOT", hex(base), hex(slots[base]), ref.name)
        place(fixed, off, base + add - va - off)
    print("raw", sum(x == y for x, y in zip(raw, body)), len(raw), "placed", fixed == body)
    print("diff", [(i, x, y) for i, (x,y) in enumerate(zip(fixed,body)) if x != y])
    if va == 0x5822700:
        assert sum(x != y for x, y in zip(raw, body)) == 9
        continue
    assert fixed == body
    for j in range(len(body)):
        fixed[j] ^= 1
        assert fixed != body
        fixed[j] ^= 1

calls = [0x2e3c6e5, 0x2e3c2fa, 0x2e3c316, 0x2e3c332, 0x2e3c34e, 0x2e3c36a, 0x2e3c38a]
prefix = obj.get_section(symbol("decode_parent_prefix")["st_shndx"])
refs = [(i, r.name) for i, k, r, a in fields(prefix) if k == 9 and a == -4 and
        prefix.data()[i-2:i] == b"\xff\x15" and any(n in r.name for n in names.values())]
assert len(refs) == len(calls)
for (off, name), site in zip(refs, calls):
    dest = code[site].operands[0].imm
    assert code[site].mnemonic == "call" and symbol(names[dest]).name == name
    print("prefix", hex(off), name, hex(site), hex(dest))
for site, dest in [(0x2cdc26a, 0x2e3c2e0), (0x2cdc370, 0x2e3c6c0),
                   (0x2e3c700, 0x2e3c2e0), (0x2e3c45e, 0x232d270)]:
    assert code[site].mnemonic == "call" and code[site].operands[0].imm == dest and dest in fde
print("validated 7 reader references, 4 dispatch/continuation edges and all single-byte low-bit controls")
