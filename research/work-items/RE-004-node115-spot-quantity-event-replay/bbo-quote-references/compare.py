"""ELF object comparison for the nested BBO quote formatter."""
import hashlib
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
import x86_115 as x


def sha(data):
    return hashlib.sha256(data).hexdigest()


im = x.load_image()
assert sha(im.blob) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
base = 0x44dbe80
outer = 0x41c9b70
assert im.exact_fde(base) == (base, base + 54)
assert im.exact_fde(outer)[1] == 0x41c9f5b
windows = {r["id"]: r for r in json.loads(Path("research/catalogue/byte-coverage.json").read_bytes())["windows"]}


def at(addr, size):
    pos = im.offset(addr)
    return im.blob[pos:pos + size]


def rip(addr):
    return addr + 4 + struct.unpack("<i", at(addr, 4))[0]


def body(elf, name):
    [sec] = [s for s in elf.iter_sections() if s.name.startswith(".text.") and
             name in s.name and "Display" in s.name]
    rel = elf.get_section_by_name(".rela" + sec.name)
    sym = elf.get_section(rel["sh_link"])
    refs = {}
    for r in rel.iter_relocations():
        assert r["r_addend"] == -4
        refs[r["r_offset"]] = (r["r_info_type"], sym.get_symbol(r["r_info_sym"]))
    return sec, refs


def literal(elf, symbol):
    start = symbol["st_value"]
    return elf.get_section(symbol["st_shndx"]).data()[start:start + symbol["st_size"]]


def check(elf, mutation=None):
    sec, refs = body(elf, "BboQuote")
    src = sec.data()
    dst = at(base, 54)
    assert len(src) == len(dst)
    assert sha(dst) == windows["node115-harness-rematch-01-44dbe80"]["target_body_sha256"]
    assert [(off, kind) for off, (kind, _) in refs.items()] == [(15, 9), (34, 2), (45, 9)]
    mask = {i for off in refs for i in range(off, off + 4)}
    if mutation == "load":
        src = src[:4] + bytes([src[4] ^ 1]) + src[5:]
    diff = [i for i in range(len(src)) if src[i] != dst[i]]
    assert set(diff) <= mask, "load"
    print("source", sha(src), src.hex())
    print("target", sha(dst), dst.hex())
    print("raw_equal", 54 - len(diff), "of 54; diff", diff, "outside fields 42/42")
    for off, (kind, sym) in refs.items():
        dest = rip(base + off)
        if mutation == "slot" and off == 15:
            dest = rip(base + 45)
        if mutation == "template" and off == 34:
            dest = rip(0x41c9e7c)
        print(off, kind, sym.name, hex(dest))
        if kind == 2:
            data = literal(elf, sym)
            assert data == at(dest, 2) == b"\xc0\x00", "template"
            print("template", data.hex())
        else:
            fn = im.relative()[dest]
            row = windows[f"node115-std-{fn:x}"]
            assert row["raw_equal"] and row["label"] == "rustc 1.95.0 " + sym.name, "slot"
            assert im.exact_fde(fn) == (row["start"], row["end"])
            digest = sha(at(fn, row["bytes"]))
            assert digest == row["target_body_sha256"]
            print("bound", hex(fn), row["bytes"], digest)
    caller, links = body(elf, "Tag200Status")
    assert rip(0x41c9e5a) == base
    assert links[0xae][1].name == sec.name[6:]
    assert links[0xdb][1].name == refs[45][1].name
    assert rip(0x41c9e87) == rip(base + 45)
    program = literal(elf, links[0xd0][1])
    assert program == at(rip(0x41c9e7c), 64)
    print("outer template", program.hex(), "caller lengths", caller.data_size, 1003)


with open(sys.argv[1], "rb") as f:
    elf = ELFFile(f)
    check(elf)
    for mutation in ("slot", "template", "load"):
        try:
            check(elf, mutation)
        except AssertionError as exc:
            assert str(exc) == mutation
            print("rejected", mutation)
        else:
            raise RuntimeError("accepted " + mutation)
