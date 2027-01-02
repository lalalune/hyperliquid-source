"""Static comparison for the #115 storage byte visitor. Run at repository root."""
import hashlib
import io
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import elftools
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import eh_frame_records

if not __debug__:
    raise RuntimeError("run without -O")

def sha(data):
    return hashlib.sha256(data).hexdigest()

target = Path("artifacts/node/115/hl-node").read_bytes()
if not (sha(target) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
    raise AssertionError()
print("node115", sha(target), "python", sys.version.split()[0], "pyelftools", elftools.__version__)
image = ELFFile(io.BytesIO(target))
frames = {r["start"]: r for r in eh_frame_records(target)[1]}
segments = [s for s in image.iter_segments() if s["p_type"] == "PT_LOAD"]

def read(va, size):
    off, = [s["p_offset"] + va - s["p_vaddr"] for s in segments
            if s["p_vaddr"] <= va and va + size <= s["p_vaddr"] + s["p_filesz"]]
    return target[off:off + size]

def relative(va, dest):
    records = struct.iter_unpack("<QQq", image.get_section_by_name(".rela.dyn").data())
    if not ([(info, add) for site, info, add in records if site == va] == [(8, dest)]):
        raise AssertionError()
    print("RELATIVE", hex(va), hex(dest))

src = Path("src/node115-storage-value-decode")
for name in ["lib.rs", "visitor.rs"]:
    print(name, sha((src / name).read_bytes()))
cmd = ["rustc", "+1.95.0", "--edition=2021", "--crate-type", "lib", "-O",
       "-C", "relocation-model=pie", "--emit=obj", str(src / "lib.rs")]
print(subprocess.check_output(cmd[:2] + ["-V"], text=True).strip(), *cmd)
with tempfile.TemporaryDirectory(dir="work") as tmp:
    builds = []
    for n in range(2):
        out = Path(tmp) / f"{n}.o"
        subprocess.run(cmd + ["-o", out], check=True)
        builds.append(out.read_bytes())
    if not (builds[0] == builds[1]):
        raise AssertionError()
print("two equal objects", sha(builds[0]))
obj = ELFFile(io.BytesIO(builds[0]))
symtab = obj.get_section_by_name(".symtab")

def relocations(section):
    table = obj.get_section_by_name(".rela" + section.name)
    for rel in table.iter_relocations() if table else ():
        sym = symtab.get_symbol(rel["r_info_sym"])
        name = sym.name or obj.get_section(sym["st_shndx"]).name
        yield rel["r_offset"], rel["r_info_type"], rel["r_addend"], name, sym

def match(code, body, sites):
    if not (len(code) == len(body)):
        raise AssertionError()
    linked = bytearray(code)
    for offset, disp in sites.items():
        if not (code[offset:offset+4] == bytes(4)):
            raise AssertionError()
        struct.pack_into("<i", linked, offset, disp)
    return linked == body

def compare(key, va, expected):
    symbol, = [s for s in symtab.iter_symbols() if key in s.name and s["st_info"]["type"] == "STT_FUNC"]
    section = obj.get_section(symbol["st_shndx"])
    code = section.data()
    frame = frames[va]
    body = read(va, frame["end"] - va)
    if not (len(code) == symbol["st_size"] == len(body) and symbol["st_value"] == 0):
        raise AssertionError()
    print(key, hex(va), hex(frame["end"]), "FDE", hex(frame["fde"]), len(code))
    print("target", sha(body), body.hex())
    print("object", sha(code), code.hex())
    sites = {}
    for pos, kind, add, name, sym in relocations(section):
        typ, label, dest = expected[pos]
        if not (kind == typ and add == -4 and label in name):
            raise AssertionError()
        sites[pos] = dest - (va + pos + 4)
        print(hex(pos), kind, add, name, "=>", hex(dest))
        if label == ".data.rel.ro":
            table = obj.get_section(sym["st_shndx"])
            if not (table.data() == read(dest, 32) == struct.pack("<4Q", 0, 0, 1, 0)):
                raise AssertionError()
            (slot, typ, addend, method, _), = relocations(table)
            if not ((slot, typ, addend) == (24, 1, 0) and "Word" in method and "Display" in method):
                raise AssertionError()
            print("vtable", table.data().hex(), method)
            relative(dest + slot, 0x43513c0)
        if label == ".Lanon":
            data = obj.get_section(sym["st_shndx"]).data()
            start = sym["st_value"]
            literal = data[start:start + sym["st_size"]]
            if not (literal == read(dest, len(literal)) == b"\x0finvalid length \xc0\x0b, expected \xc0\0"):
                raise AssertionError()
            print("template", literal.hex())
    if not (sites.keys() == expected.keys() and match(code, body, sites)):
        raise AssertionError()
    for i in range(len(body)):
        corrupt = bytearray(body)
        corrupt[i] ^= 1
        if not (not match(code, corrupt, sites)):
            raise AssertionError()
    print("raw equal", sum(a == b for a,b in zip(code,body)), "resolved", len(body),
          "one-bit corruptions rejected", len(body))

if not (read(0x3152307, 5) == b"\xe8" + struct.pack("<i", 0x43ca520 - 0x315230c)):
    raise AssertionError()
print("reader call", hex(0x3152307), read(0x3152307, 5).hex())
compare("10visit_word", 0x43ca520, {
    0x46: (2, ".data.rel.ro", 0x6485b08), 0x59: (4, "14invalid_length", 0x2f7fe90)})
compare("14invalid_length", 0x2f7fe90, {
    0x24: (9, "impjNt", 0x64df6c8), 0x3a: (2, "RF$T", 0x452a050),
    0x46: (2, ".Lanon", 0x44a7ff), 0x50: (4, "6render", 0x3046740)})
compare("RF$T", 0x452a050, {})
relative(0x64df6c8, 0x1689420)
relative(0x64df6f0, 0x1680500)
if not (read(0x459040, 8) == struct.pack("<Q", 256)):
    raise AssertionError()
if not (read(0x4369b8, 43) == b"\xc0\x28 bits of binary data in big endian order\0"):
    raise AssertionError()
print("formatter", read(0x43513c0, 58).hex(), read(0x459040, 8).hex(), read(0x4369b8, 43).hex())
