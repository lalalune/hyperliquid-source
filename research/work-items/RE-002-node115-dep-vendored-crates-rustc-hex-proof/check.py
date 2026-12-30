"""Offline #115 comparison. Run via replay.sh from the repository root."""
import csv
import hashlib
import io
import json
import struct
import subprocess
import sys
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions must be enabled")
root = Path(sys.argv[1])
items = root / "research/work-items"
node = (root / "artifacts/node/115/hl-node").read_bytes()
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sha = lambda data: hashlib.sha256(data).hexdigest()
assert sha(node) == digest
print("RE-002 #115", digest, "python", sys.version.split()[0],
      "capstone", cs.__version__, "elftools", elftools.__version__)
elf = ELFFile(io.BytesIO(node))
assert elf["e_machine"] == "EM_X86_64"


def one(xs):
    value, = xs
    return value


def load(name):
    return json.loads((items / ("RE-002-" + name)).read_text(encoding="utf-8"))


inv = load("node115-vendor-inventory/inventory.json")
vendor = one(x for x in inv["vendored"] if x["directory"] == "rustc-hex")
assert inv["target"]["sha256"] == digest and vendor["source_files"] == ["src/lib.rs"]
fact = one(x for x in load("build-provenance/provenance-115.json")["facts"]
           if x["key"] == "crate.z_vendor_dir" and x["value"]["dir"] == "rustc-hex")
assert vendor["version_in_path"] is fact["value"]["version_in_path"] is None
path = b"z_vendor/rustc-hex/src/lib.rs"
assert node.count(path) == 1 and node.index(path) == int(fact["evidence"]["file_offset"], 16)
print("unversioned", path.decode(), hex(node.index(path)))


def read(va, size):
    pos = one(elf.address_offsets(va, size))
    return node[pos:pos+size]


def section(obj, name):
    return obj.get_section_by_name(name)


def relative(obj):
    return {a: v for a, kind, v in struct.iter_unpack("<QQq", section(obj, ".rela.dyn").data())
            if kind == 8}


rel = relative(elf)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
with (root / "work/index/node-115-fde.tsv").open() as f:
    index = {int(r["start_va"], 16): r for r in csv.DictReader(f, delimiter="\t")}


def body(start):
    row = index[start]
    fde = int(row["fde_va"], 16)
    _, cie, delta, size = struct.unpack("<IIiI", read(fde, 16))
    assert fde + 4 - cie == int(row["cie_va"], 16)
    assert fde + 8 + delta == start and start + size == int(row["end_va"], 16)
    return read(start, size)


def decode(start):
    raw = body(start)
    ins = {i.address: i for i in md.disasm(raw, start)}
    assert sum(i.size for i in ins.values()) == len(raw)
    return ins


def rip(i):
    m = one(o.mem for o in i.operands if o.type == cs.CS_OP_MEM)
    assert m.base == cs.x86.X86_REG_RIP
    return i.address + i.size + m.disp


def branch(i, mnemonic):
    assert i.mnemonic == mnemonic and i.operands[0].type == cs.CS_OP_IMM
    return i.operands[0].imm


# Prior linked formatter and iterator bodies, checked independently of the new code.
base = "node115-primitive-types-link/"
prior = load(base + "linked-comparison.json")
image = (items / ("RE-002-" + base) / "linked-code.bin").read_bytes()
assert prior["target_sha256"] == digest and sha(image) == prior["code_sha256"]
peers = {}
for key in ("FromHexError$u20$as$u20$core..fmt..Debug", "FromHexError$u20$as$u20$core..fmt..Display",
            "FromHexIter"):
    row = one(r for r in prior["records"] if key in r["builds"][0]["symbol"])
    va, off = row["start"], row["offset"]
    assert body(va) == image[off:off+len(body(va))]
    peers[key.split("..")[-1]] = va
    print("prior", hex(va), len(body(va)), key)
capture = 0x5c8afb0
std = load("node115-thinlto-constant-references/linked-comparison.json")
assert std["target_sha256"] == digest
assert sha(body(capture)) == one(r for r in std["records"] if r["start"] == capture)["target_body_sha256"]
got = section(elf, ".got")
slot = one(a for a, v in rel.items() if v == capture and
           got["sh_addr"] <= a < got["sh_addr"] + got["sh_size"])

obj = ELFFile(io.BytesIO(Path("probe.o").read_bytes()))
sections = list(obj.iter_sections())


def find(key, source=sections):
    return one(s.name for s in source if s.name.startswith(".text.") and key in s.name)


def refs(name):
    rs = section(obj, ".rela" + name)
    symbols = obj.get_section(rs["sh_link"])
    result = {}
    for r in rs.iter_relocations():
        sym = symbols.get_symbol(r["r_info_sym"])
        dest = sym.name or sections[sym["st_shndx"]].name
        result[r["r_offset"]] = (r["r_info_type"], dest, r["r_addend"] + sym["st_value"])
    return result


borrow = find("10object_ref")
new = find("3new17")
desc = find("FromHexError$u20$as$u20$core..error..Error$GT$11description")
table = refs(borrow)[7][1]
tr = refs(table)
assert tr[64] == (1, desc, 0)
assert all(tr[k][0::2] == (1, 0) and "rustc_hex..FromHexError" in tr[k][1]
           and tag in tr[k][1] for k, tag in [(24, "fmt..Debug"), (32, "fmt..Display")])
# Resolve by two distinct formatter slots, before looking at object_ref.
vt = one(a-24 for a, v in rel.items() if v == peers["Debug"] and rel.get(a+8) == peers["Display"])
assert read(vt, 24) == section(obj, table).data()[:24]
assert rel[rel[vt+40]+24] == peers["Display"]
desc_va = rel[vt+64]
print("Error table", hex(vt), "header", read(vt, 24).hex())
for off, (kind, symbol, add) in tr.items():
    assert kind == 1 and add == 0
    print(" R_X86_64_64", hex(off), symbol, "target", hex(rel[vt+off]))

# The error arm of the 20-byte parser reaches the conversion directly.
parser = decode(0x150d640)
for a in (0x150d7a2, 0x150d801):
    assert rel[rip(parser[a])] == peers["FromHexIter"]
assert parser[0x150d7b6].op_str == "rbp" and parser[0x150d7b6].mnemonic == "call"
assert parser[0x150d7e0].op_str == "eax, 2" and parser[0x150d7f1].op_str == "r13, 0x14"
assert branch(parser[0x150d7bf], "je") == 0x150d83c
assert branch(parser[0x150d7e3], "jne") == 0x150d8e7
assert not any(i.group(cs.CS_GRP_JUMP) for a, i in parser.items() if 0x150d8e7 <= a < 0x150d920)
new_va = branch(parser[0x150d920], "call")
# Independent constructor placement from its anyhow table xref, not new's call.
ctor = 0x14cc440
any_vt = rip(decode(ctor)[ctor+5])
outer_name = one(s.name for s in sections if s.name.startswith(".data.rel.ro.")
            and section(obj, ".rela"+s.name) and refs(s.name).get(8) == (1, borrow, 0))
outer = refs(outer_name)
assert "object_downcast" in outer[24][1]
assert refs(refs(new)[31][1])[10] == (2, outer_name, -4)
assert decode(ctor)[ctor+5].mnemonic == "lea"
borrow_va = rel[any_vt+8]
down = rel[any_vt+24]
type_fn = rel[vt+56]
tid = rip(decode(type_fn)[type_fn+3])
assert rip(decode(down)[down+4]) == tid
assert rip(decode(rel[any_vt-48+24])[rel[any_vt-48+24]+4]) != tid
def constant(name):
    rs = section(obj, ".rela" + name)
    r = one(rs.iter_relocations())
    sym = obj.get_section(rs["sh_link"]).get_symbol(r["r_info_sym"])
    assert r["r_info_type"] == 2 and r["r_addend"] == -4
    start = sym["st_value"]
    return sections[sym["st_shndx"]].data()[start:start+16]


local_id = constant(tr[56][1])
assert local_id == constant(outer[24][1]) and local_id != read(tid, 16)
print("compiled type_id/downcast agree locally but differ from target", local_id.hex())
print("parser 0x150d920 ->", hex(new_va), "constructor", hex(ctor), "anyhow", hex(any_vt),
      "borrow", hex(borrow_va), "downcast", hex(down))
print("type_id", hex(type_fn), "shared with downcast", hex(tid), read(tid, 16).hex(),
      "adjacent table rejected")
print("Backtrace::capture slot", hex(slot), "->", hex(capture))

# Resolve both non-unique strings by their unique compiler-section concatenation.
strings = [s for s in sections if s.name in {r[1] for r in refs(desc).values()}]
ro = section(elf, ".rodata")
pair = b"".join(s.data() for s in strings)
def locate(data):
    if data.count(pair) != 1:
        raise ValueError("missing or ambiguous description pair")
    return ro["sh_addr"] + data.index(pair)


assert len(strings) == 2
loc = locate(ro.data())
print("rodata", hex(loc), pair.hex(), "individual counts", [ro.data().count(s.data()) for s in strings])
ctor_name = refs(new)[31][1]
cap_name = refs(new)[20][1]
assert "9construct" in ctor_name and cap_name.endswith("9Backtrace7capture")
assert refs(new) == {20: (9, cap_name, -4), 31: (4, ctor_name, -4)}
windows = {"desc": (desc_va, desc), "borrow": (borrow_va, borrow), "new": (new_va, new)}
layout = {"strings": (loc, " ".join(s.name for s in strings)), **windows,
          "ctor": (ctor, ctor_name), "table": (vt, table)}


def link(got_base):
    script = ["SECTIONS {"]
    for label, (addr, name) in sorted(layout.items(), key=lambda e: e[1][0]):
        script.append(f' .{label} {addr:#x} : {{ *({name}) }}')
    script.extend([f' .got {got_base:#x} : {{ *(.got) }}', ' .text 0x7000000 : { *(.text*) }', '}'])
    Path("layout").write_text("\n".join(script), encoding="utf-8")
    subprocess.run(["ld", "-shared", "-T", "layout", "probe.o", "-o", "layout.so"], check=True)
    linked = ELFFile(io.BytesIO(Path("layout.so").read_bytes()))
    dyn = section(linked, ".dynsym")
    entry = one(r["r_offset"] for r in section(linked, ".rela.dyn").iter_relocations()
                if r["r_info_type"] == 6 and dyn.get_symbol(r["r_info_sym"]).name == cap_name)
    return linked, entry


# Let ld allocate its GOT, then shift the section to align one named import.
trial = 0x6500000
_, entry = link(trial)
linked, entry = link(slot - (entry-trial))
assert entry == slot and relative(linked)[vt+64] == desc_va
assert section(linked, ".strings").data() == pair
assert section(linked, ".table")["sh_addr"] == vt
assert section(linked, ".ctor")["sh_addr"] == ctor
print("construct sizes compiled/target", section(obj, ctor_name).data_size, len(body(ctor)), "excluded")
total = before = 0
for label, (va, name) in windows.items():
    target = body(va)
    raw = section(obj, name).data()
    out = section(linked, "."+label)
    assert out["sh_addr"] == va and out.data() == target and len(raw) == len(target)
    ins = list(decode(va).values())
    assert ins[-1].mnemonic == "ret" and not any(i.group(cs.CS_GRP_JUMP) for i in ins)
    diff = [i for i, (x, y) in enumerate(zip(raw, target)) if x != y]
    assert diff == sorted(i for k in refs(name) for i in range(k, k+4))
    print(label, hex(va), name, "raw", raw.hex(), "diff", diff)
    for k, (kind, dest, add) in refs(name).items():
        print(" ", hex(k), "R_X86_64_" + {2:"PC32", 4:"PLT32", 9:"GOTPCREL"}[kind], dest, add)
    print(" linked=target", target.hex(), "raw equal", len(raw)-len(diff), "linked equal", len(raw))
    total += len(raw)
    before += len(raw)-len(diff)
negative = ELFFile(io.BytesIO(Path("negative.o").read_bytes()))
alt = section(negative, find("10object_ref", negative.iter_sections())).data()
assert alt[3] == 8 and body(borrow_va)[3] == 56
print("no std_backtrace object_ref", alt.hex(), "rejected at +3 outside relocation")
bad = bytearray(ro.data())
bad[loc-ro["sh_addr"]] ^= 1
try:
    locate(bad)
except ValueError:
    assert bad.count(pair) == 0
else:
    raise AssertionError("accepted corrupt literal")
print("corrupt rodata first byte rejected, pair count", bad.count(pair))
print("raw", before, "linked", total, "of", total, "mask none")
