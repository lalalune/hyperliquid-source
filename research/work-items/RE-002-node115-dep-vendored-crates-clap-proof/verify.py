"""Static comparison from repository root. No target execution."""
import csv
import hashlib
import json
import re
import struct
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP, CS_OP_IMM
from elftools.elf.elffile import ELFFile

def _strict_object_pairs_262_2234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



if not __debug__:
    raise RuntimeError("assertions required")

packet = Path(__file__).resolve().parent
items = packet.parent
sha = lambda b: hashlib.sha256(b).hexdigest()
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
target = Path("artifacts/node/115/hl-node")
data = target.read_bytes()
elf = ELFFile(target.open("rb"))
obj = ELFFile(open("work/clap-proof/probe.o", "rb"))
assert sha(data) == digest and elf["e_machine"] == "EM_X86_64"
print("node115", digest)
inv = json.loads((items / "RE-002-node115-vendor-inventory/inventory.json").read_text(), object_pairs_hook=_strict_object_pairs_262_2234)
prov = json.loads((items / "RE-002-build-provenance/provenance-115.json").read_text(), object_pairs_hook=_strict_object_pairs_262_2234)
assert prov["sha256"] == inv["target"]["sha256"] == digest
entry, = [v for v in inv["vendored"] if v["directory"] == "clap"]
fact, = [f for f in prov["facts"] if f["key"] == "crate.z_vendor_dir"
         and f["value"]["dir"] == "clap"]
paths = list(re.finditer(rb"z_vendor/clap/([a-z_/]+\.rs)", data))
assert entry["version_in_path"] is fact["value"]["version_in_path"] is None
assert sorted(m[1].decode() for m in paths) == entry["source_files"]
assert len(paths) == fact["evidence"]["occurrences"] == 11
assert paths[0].start() == int(fact["evidence"]["file_offset"], 16)
print("vendor offsets", *(hex(m.start()) for m in paths))

def read(va, n):
    off, = elf.address_offsets(va, n)
    return data[off:off+n]

def locate(blob):
    ro = elf.get_section_by_name(".rodata")
    return [ro["sh_addr"] + m.start() for m in re.finditer(re.escape(blob), ro.data())]

present, lookup = 0x4e4c8e0, 0x4e4ca30
callers = [0x564cce0, 0x564d390, 0x5654bf0]
helpers = {0x4e52640: "hash_one", 0x16815e0: "from_utf8", 0x1680bd0: "expect_failed"}
wanted = {present, lookup, *helpers, *callers}
bodies = {}
with open("work/index/node-115-fde.tsv") as index:
    for row in csv.DictReader(index, delimiter="\t"):
        start = int(row["start_va"], 16)
        if start not in wanted:
            continue
        fde = int(row["fde_va"], 16)
        length, back, disp, size = struct.unpack("<IIiI", read(fde, 16))
        cie = fde + 4 - back
        assert cie == int(row["cie_va"], 16) and length >= 12
        assert (cie, read(cie, 25)) in [
            (0xca6ed8, bytes.fromhex("1400000000000000017a5200017810011b0c07089001000010")),
            (0x103d604, bytes.fromhex("1c00000000000000017a504c5200017810079b11244b051b1b"))]
        # Both CIEs specify R=0x1b, a signed PC-relative 32-bit start.
        assert fde + 8 + disp == start and start + size == int(row["end_va"], 16)
        assert start not in bodies
        bodies[start] = read(start, size)
assert bodies.keys() == wanted
for w in json.load(open("research/catalogue/byte-coverage.json"), object_pairs_hook=_strict_object_pairs_262_2234)["windows"]:
    if w["start"] in helpers:
        assert helpers[w["start"]] in w["label"]
        assert sha(bodies[w["start"]]) == w["target_body_sha256"]
        print(w["id"], w["label"])
        del helpers[w["start"]]
assert not helpers

decoder = Cs(CS_ARCH_X86, CS_MODE_64)
decoder.detail = True

def decode(start):
    ins = list(decoder.disasm(bodies[start], start))
    assert sum(i.size for i in ins) == len(bodies[start])
    return ins

for start in [present, lookup]:
    ins = decode(start)
    boundaries = {i.address for i in ins}
    jumps = [i for i in ins if i.group(CS_GRP_JUMP)]
    assert all(i.operands[0].type == CS_OP_IMM and i.operands[0].imm in boundaries
               for i in jumps)
    print(hex(start), len(ins), "instructions, direct branch edges",
          *(f"{i.address:x}->{i.operands[0].imm:x}" for i in jumps))

for start, expected in zip(callers, [2, 2, 20]):
    ins = decode(start)
    sites = [k for k, i in enumerate(ins) if i.mnemonic == "call"
             and i.operands[0].type == CS_OP_IMM and i.operands[0].imm == lookup]
    assert len(sites) == expected
    print("caller", hex(start), *(hex(ins[k].address) for k in sites))
    if start == callers[0]:
        for k, name in zip(sites, [b"chain", b"key"]):
            ptr, size, arg = ins[k-3:k]
            assert ptr.bytes[:3] == b"\x48\x8d\x35" and size.bytes == b"\xba" + struct.pack("<I", len(name))
            assert read(ptr.address + ptr.size + ptr.disp, len(name)) == name
            assert arg.bytes == b"\x4c\x89\xf7" and ins[k+1].op_str == "rax, rax"
            print(name.decode(), *(i.bytes.hex() for i in ins[k-3:k+2]))

dyn = list(struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()))
def relative(value):
    slot, = [a for a, kind, addend in dyn if kind == 8 and addend == value]
    return slot

sym = elf.get_section_by_name(".dynsym")
bcmp, = [a for a, info, addend in dyn if info & 0xffffffff == 6
         and sym.get_symbol(info >> 32).name == "bcmp" and addend == 0]
section = obj.get_section_by_name
path = section(".rodata.str1.1").data()
assert path.endswith(b"/z_vendor/clap/src/args/arg_matches.rs\0")
file_va, = locate(path)
loc = relative(file_va)
location, = [s for s in obj.iter_sections() if s.name.startswith(".data.rel.ro.")]
pointer, = section(".rela" + location.name).iter_relocations()
assert pointer["r_offset"] == pointer["r_addend"] == 0 and pointer["r_info_type"] == 1
symbols = section(".symtab")
def definition(r):
    s = symbols.get_symbol(r["r_info_sym"])
    return s.name if s["st_shndx"] == "SHN_UNDEF" else obj.get_section(s["st_shndx"]).name

assert definition(pointer) == ".rodata.str1.1"
assert read(loc, 24) == location.data() == struct.pack("<QQII", 0, len(path)-1, 121, 40)
print("Location", hex(loc), hex(file_va), path[:-1].decode(), "121:40")
literal, = [s for s in obj.iter_sections() if s.name.startswith(".rodata..Lanon")]
assert literal.data() == b"unexpected invalid UTF-8 code point"
messages = locate(literal.data())
assert len(messages) == 4

def compare(name, va, bindings):
    raw = section(".text." + name).data()
    rels = list(section(".rela.text." + name).iter_relocations())
    assert len(rels) == len(bindings)
    actual = bodies[va]
    assert len(raw) == len(actual)
    print(name, len(raw), "source", sha(raw), "target", sha(actual),
          "raw equal", sum(x == y for x, y in zip(raw, actual)))
    candidates = [bytearray(raw)]
    for r, (symbol, kind, addresses) in zip(rels, bindings):
        off = r["r_offset"]
        assert symbol in definition(r) and r["r_info_type"] == kind and r["r_addend"] == -4
        assert raw[off:off+4] == bytes(4)
        print(hex(off), kind, symbol, *(hex(a) for a in addresses))
        expanded = []
        for candidate in candidates:
            for addr in addresses:
                code = candidate.copy()
                struct.pack_into("<i", code, off, addr + r["r_addend"] - (va + off))
                expanded.append(code)
        candidates = expanded
    def matches(blob):
        return [k for k, code in enumerate(candidates) if code == blob]
    winner, = matches(actual)
    print("linked byte differences", [sum(a != b for a, b in zip(c, actual)) for c in candidates],
          "winner index", winner)
    for off in [0] + [r["r_offset"] for r in rels]:
        corrupt = bytearray(actual)
        corrupt[off] ^= 1
        assert not matches(corrupt)
    print("corrupt copies rejected", len(rels)+1)

hash_call = ("hash_one", 4, [0x4e52640])
cmp_slot = ("bcmp", 9, [bcmp])
compare("present", present, [cmp_slot, hash_call, cmp_slot])
compare("lookup", lookup, [hash_call, cmp_slot, ("from_utf8", 9, [relative(0x16815e0)]),
                           (literal.name, 2, messages), (location.name, 2, [loc]),
                           ("expect_failed", 9, [relative(0x1680bd0)])])

# Compare the same compiler input at the other optimization level.
alternate = ELFFile(open("work/clap-proof/opt3.o", "rb"))
for name, va in [("lookup", lookup), ("present", present)]:
    src = alternate.get_section_by_name(".text." + name).data()
    fields = {j for rel in alternate.get_section_by_name(".rela.text." + name).iter_relocations()
              for j in range(rel["r_offset"], rel["r_offset"] + 4)}
    mismatches = [i for i, (x, y) in enumerate(zip(src, bodies[va])) if i not in fields and x != y]
    print("opt3", name, len(src), "different outside own rel32 fields in common prefix",
          len(mismatches), "first", mismatches[:5])
    if name == "lookup":
        assert len(src) == len(bodies[va]) and mismatches
