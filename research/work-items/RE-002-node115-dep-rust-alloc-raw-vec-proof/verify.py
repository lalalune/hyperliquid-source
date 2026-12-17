"""Offline #115 RawVec replay. Run from repository root with Python 3."""
import hashlib
import json
import struct
import subprocess as sp
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

packet = Path(__file__).resolve().parent
items = packet.parent
target = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sha = lambda b: hashlib.sha256(b).hexdigest()
G, F = 0x144dcf0, 0x144dd50
sizes = {G: 88, F: 134}
slots = {0x64df498: (0x141e264, "handle_error"),
         0x64df588: (0x635a7a0, "_rjem_realloc"),
         0x64df480: (0x6355830, "_rjem_malloc")}
elf = ELFFile(target.open("rb"))
inv = json.loads((items / "RE-002-node115-vendor-inventory/inventory.json").read_text())
prov = json.loads((items / "RE-002-build-provenance/provenance-115.json").read_text())
assert sha(target.read_bytes()) == digest == inv["target"]["sha256"] == prov["sha256"]
commit = next(f["value"] for f in prov["facts"] if f["key"] == "rustc.commit_path")
rust = ["rustc", "+1.95.0"]
version = sp.check_output(rust + ["-Vv"], text=True)
assert commit in version and inv["rustc"] in version
assert commit.encode() in elf.get_section_by_name(".rodata").data()
comment = elf.get_section_by_name(".comment").data()
assert inv["rustc"].encode() in comment and inv["lld"].encode() in comment
sysroot = Path(sp.check_output(rust + ["--print", "sysroot"], text=True).strip())
source = sysroot / "lib/rustlib/src/rust/library/alloc/src/raw_vec/mod.rs"
assert sha(source.read_bytes()) == "76011c902ab137f3c1ab91432133d1f4ff6038e33fa60bf62a5e325bd12981a4"
print(digest, version.strip(), "capstone", cs.__version__)
print("raw_vec/mod.rs", sha(source.read_bytes()))
text = elf.get_section_by_name(".text")
code = text.data()


def body(va, length):
    pos = va - text["sh_addr"]
    assert 0 <= pos <= len(code) - length
    return code[pos:pos + length]


# Decode only through these two records. readelf reports section-relative FDE offsets.
eh = elf.get_section_by_name(".eh_frame")["sh_addr"]
with sp.Popen(["readelf", "-wf", target], stdout=sp.PIPE, text=True) as frames:
    for va, size in sizes.items():
        line = next(s for s in frames.stdout if f"pc={va:016x}.." in s)
        assert line.strip().endswith(f"..{va+size:016x}")
        print(line.strip(), "FDE", hex(eh + int(line.split()[0], 16)))
    frames.terminate()

got = {}
for r in elf.get_section_by_name(".rela.dyn").iter_relocations():
    addr = r["r_offset"]
    if addr in slots:
        assert r["r_info"] == 8 and addr not in got
        got[addr] = r["r_addend"]
assert got == {k: v[0] for k, v in slots.items()}
catalogue = json.loads(Path("research/catalogue/byte-coverage.json").read_bytes())
for va, name in slots.values():
    row, = [x for x in catalogue["windows"] if x["start"] == va and name in x["label"]]
    assert row["raw_equal"] and sha(body(va, row["bytes"])) == row["target_body_sha256"]
    print(hex(va), name, row["id"], row["bytes"], row["target_body_sha256"])
del catalogue

old = items / "RE-002-i3929-harness-same-extent-wave2"
record, = [x for x in json.loads((old / "census.json").read_text())["records"] if x["start"] == F]
off = record["source_offset"]
prior = (old / "bodies.bin").read_bytes()[off:off+134]
assert sha(prior) == record["source_body_sha256"]
assert sha(body(F, 134)) == record["target_body_sha256"]


def diff(a, b):
    assert len(a) == len(b)
    return [i for i in range(len(a)) if a[i] != b[i]]


print("prior raw differences", diff(prior, body(F, 134)))
out = Path("work/rbuild")
sp.run(["cargo", "+1.95.0", "rustc", "--manifest-path", packet / "Cargo.toml",
        "--target-dir", out, "--offline", "--locked", "--release", "-j2",
        "--bin", "growth", "--", "-Csave-temps"], check=True)
obj, = (out / "release/deps").glob("growth-*.growth-*.growth.*.rcgu.o.rcgu.o")
o = ELFFile(obj.open("rb"))
symtab = o.get_section_by_name(".symtab")
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def link(va, name, edges):
    sym, = [s for s in symtab.iter_symbols() if "5alloc7raw_vec" in s.name and name in s.name]
    sec = o.get_section(sym["st_shndx"])
    raw = sec.data()
    assert sym["st_value"] == 0 and sym["st_size"] == len(raw) == sizes[va]
    expected = body(va, len(raw))
    print(hex(va), sym.name, "object", raw.hex(), "target", expected.hex())
    linked = bytearray(raw)
    rel = o.get_section_by_name(".rela" + sec.name)
    assert rel.num_relocations() == len(edges)
    for r in rel.iter_relocations():
        pos = r["r_offset"]
        dest = edges[pos]
        symbol = symtab.get_symbol(r["r_info_sym"])
        assert r["r_addend"] == -4
        if dest == F:
            assert r["r_info_type"] == 4 and raw[pos-1] == 0xe8
            assert "11finish_grow" in o.get_section(symbol["st_shndx"]).name
            assert symbol["st_value"] == 0
        else:
            assert r["r_info_type"] == 9 and raw[pos-2:pos] == b"\xff\x15"
            assert slots[dest][1] in symbol.name
        struct.pack_into("<i", linked, pos, dest + r["r_addend"] - (va + pos))
        print("rel", pos, r["r_info_type"], hex(dest), "=>", hex(got.get(dest, dest)))
    print("raw diff", diff(raw, expected), "placed diff", diff(linked, expected))
    inst = list(md.disasm(expected, va))
    assert sum(i.size for i in inst) == len(expected)
    for i in inst:
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].imm in {j.address for j in inst}
            print(hex(i.address), i.mnemonic, i.op_str)
    return bytes(linked)


caller = link(G, "8grow_one", {42: F, 84: 0x64df498})
callee = link(F, "11finish_grow", {71: 0x64df588, 99: 0x64df480})
assert caller == body(G, 88)
assert diff(callee, body(F, 134)) == [38, 39, 40, 41, 42, 44, 45]
assert diff(prior, body(F, 134)) == [14, 18, 71, 72, 73, 74, 99, 100, 101, 102]


def instructions(b):
    return [(i.mnemonic, i.op_str) for i in md.disasm(b, F)]


# Separate semantic check. No instruction reordering in the byte comparison.
def equivalent(candidate):
    a, b = instructions(callee), instructions(candidate)
    pair = [("mov", "r15d, 1"), ("or", "cl, al")]
    i = a.index(pair[0])
    return (len(candidate) == 134 and a[:i] == b[:i] and a[i:i+2] == pair
            and b[i:i+2] == pair[::-1] and a[i+2:] == b[i+2:])


assert equivalent(body(F, 134))
for offset in (14, 71):
    corrupt = bytearray(body(F, 134))
    corrupt[offset] ^= 1
    assert not equivalent(corrupt)
    print("rejected target bit flip at", offset)
print("PASS grow_one 88/88 placed, finish_grow 127/134 placed (unqualified)")
