"""RE-008. Compare two compiler CIEs, three FDEs and their header entries."""
import hashlib
import json
from pathlib import Path
import struct
import sys

import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("requires assertions")
print("RE-008 #3926", sys.version, elftools.__version__)
w = Path(sys.argv[1])
parent = Path(__file__).parent.parent
doc = json.loads((parent/"records.json").read_text(encoding="utf-8"))
sha = lambda data: hashlib.sha256(data).hexdigest()
node = Path("artifacts/node/115/hl-node")
digest = sha(node.read_bytes())
assert digest == doc["target_sha256"] == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest)
elf = ELFFile(node.open("rb"))
for name, expected in doc["inputs"].items():
    assert sha(Path(name).read_bytes()) == expected
    print(name, expected)
for name, expected in doc["build"].items():
    assert sha((w/"a"/name).read_bytes()) == sha((w/"b"/name).read_bytes()) == expected
    print("both", name, expected)


def read(addr, n):
    off, = elf.address_offsets(addr, n)
    elf.stream.seek(off)
    return elf.stream.read(n)


def u32(b, i):
    return struct.unpack_from("<I", b, i)[0]


def disp(dst, field):
    return struct.pack("<i", dst-field)


def relocations(obj, name):
    section = obj.get_section_by_name(".rela"+name)
    syms = obj.get_section(section["sh_link"])
    for r in section.iter_relocations():
        sym = syms.get_symbol(r["r_info_sym"])
        label = sym.name or obj.get_section(sym["st_shndx"]).name
        yield r["r_offset"], r["r_info_type"], label, r["r_addend"]


header = elf.get_section_by_name(".eh_frame_hdr")
h = header["sh_addr"]
data = header.data()
eh = elf.get_section_by_name(".eh_frame")["sh_addr"]
assert data[:4] == bytes.fromhex("011b033b") and data[4:8] == disp(eh, h+4)
assert len(data) == 12+8*u32(data, 8)
index = {}
for i, (start, ptr) in enumerate(struct.iter_unpack("<ii", data[12:])):
    index.setdefault(h+start, []).append((h+ptr, h+12+8*i))
print("header", hex(h), data[:12].hex(), "eh_frame", hex(eh))
# Disjoint anchor. The personality's own FDE also uses the Rust cleanup CIE.
fn = 0x5cad7b0
(anchor, _), = index[fn]
ref = read(anchor, 16)
assert ref[8:16] == disp(fn, anchor+8)+struct.pack("<I", 0x59f)
cleanup = anchor+4-u32(ref, 4)
dyn = elf.get_section_by_name(".rela.dyn")
(j, slot), = [(j, r["r_offset"]) for j, r in enumerate(dyn.iter_relocations())
         if r["r_info_type"] == 8 and r["r_info_sym"] == 0 and r["r_addend"] == fn]
print("personality", hex(fn), hex(anchor), ref.hex(), "CIE", hex(cleanup), "slot", hex(slot))
compared = {}


def check(label, addr, source, candidate):
    actual = read(addr, len(candidate))
    assert len(source) == len(actual) and candidate == actual, (label, hex(addr))
    if addr in compared:
        assert compared[addr] == actual
        return
    compared[addr] = actual
    print(label, hex(addr), len(actual), "raw", sum(a == b for a, b in zip(source, actual)),
          source.hex(), "placed", actual.hex())


# The runtime loader writes bias+fn. Verify the complete on-disk relocation separately.
rela = struct.pack("<QQq", slot, 8, fn)
check("RELA", dyn["sh_addr"]+24*j, rela, rela)
for row in doc["records"]:
    va = int(row["start"], 16)
    (target, entry), = index[va]
    assert target == eh+int(row["unwind"]["offset"], 16)
    obj = ELFFile((w/"a"/row["object"]).open("rb"))
    sec = row["section"]
    code = obj.get_section_by_name(sec).data()
    assert sha(code) == row["source_sha256"] and sha(read(va, len(code))) == row["target_sha256"]
    print("code", hex(va), len(code), sec)
    frame = obj.get_section_by_name(".eh_frame").data()
    refs = list(relocations(obj, ".eh_frame"))
    pos, = [off-8 for off, kind, name, add in refs if (kind, name, add) == (2, sec, 0)]
    fde = frame[pos:pos+4+u32(frame, pos)]
    assert u32(fde, 12) == len(code) and fde[16] in (0, 4)
    origin = pos+4-u32(fde, 4)
    cie = frame[origin:origin+4+u32(frame, origin)]
    linked = bytearray(cie)
    out = bytearray(fde)
    cie_va = cleanup if fde[16] else eh
    out[4:8] = struct.pack("<I", target+4-cie_va)
    out[8:12] = disp(va, target+8)
    fields = [(pos+8, 2, sec, 0)]
    assert [r for r in refs if origin <= r[0] < origin+len(cie)] == (
        [(origin+19, 2, "DW.ref.rust_eh_personality", 0)] if fde[16] else [])
    if fde[16]:
        name = sec.replace(".text.", ".gcc_except_table.")
        lsda = obj.get_section_by_name(name).data()
        at = int(row["unwind"]["lsda_va"], 16)
        fields.append((pos+17, 2, name, 0))
        out[17:21] = disp(at, target+17)
        check("LSDA", at, lsda, lsda)
        indirect = "DW.ref.rust_eh_personality"
        assert (origin+19, 2, indirect, 0) in refs and cie[18] == 0x9b
        cell = ".data."+indirect
        assert list(relocations(obj, cell)) == [(0, 1, "rust_eh_personality", 0)]
        zero = obj.get_section_by_name(cell).data()
        assert zero == bytes(8)
        check("RELATIVE-cell", slot, zero, zero)
        linked[19:23] = disp(slot, cie_va+19)
        assert disp(fn, cie_va+19) != read(cie_va+19, 4)
    assert [r for r in refs if pos <= r[0] < pos+len(fde)] == fields
    check("CIE", cie_va, cie, linked)
    check("FDE", target, fde, out)
    pair = disp(va, h)+disp(target, h)
    check("index", entry, pair, pair)
    wrong = eh if fde[16] else cleanup
    assert target+4-u32(read(target+4, 4), 0) != wrong
    print("alternate CIE rejected", hex(wrong))
for addr, block in compared.items():
    for i in range(len(block)):
        corrupt = bytearray(block)
        corrupt[i] ^= 1
        assert corrupt != read(addr, len(block))
print("distinct records", len(compared), "bytes and rejected mutations", sum(map(len, compared.values())))
