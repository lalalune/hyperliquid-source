"""Offline #115 std hashbrown clone replay. Run from the repository root."""
import bisect
import csv
import hashlib
import json
import re
import struct
import subprocess
import tempfile
import tomllib
from collections import Counter
from io import BytesIO
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP, CS_GRP_RET
from capstone.x86 import X86_OP_IMM
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

packet = Path(__file__).resolve().parent
base = 0x3ec4290
digest = lambda b: hashlib.sha256(b).hexdigest()
raw = Path("artifacts/node/115/hl-node").read_bytes()
assert digest(raw) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest(raw))
elf = ELFFile(BytesIO(raw))
sections = {s.name: s for s in elf.iter_sections()}


def read(address, size, section=".text"):
    s = sections[section]
    offset = address - s["sh_addr"]
    assert 0 <= offset <= s["sh_size"] - size
    p = s["sh_offset"] + offset
    return raw[p:p + size]


rust = ["rustc", "+1.95.0"]
version = subprocess.check_output(rust + ["-vV"], text=True)
assert "59807616e1fa2540724bfbac14d7976d7e4a3860" in version
assert version.splitlines()[0].replace("rustc ", "rustc version ").encode() in sections[".comment"].data()
print(version.splitlines()[0])
lib = Path(subprocess.check_output(rust + ["--print", "target-libdir"], text=True).strip())
library = lib.parents[1] / "src/rust/library"
lock = tomllib.loads((library / "Cargo.lock").read_text())
pin, = [p for p in lock["package"] if p["name"] == "hashbrown"]
dep = tomllib.loads((library / "std/Cargo.toml").read_text())["dependencies"]["hashbrown"]
vendor = packet.parent / "RE-002-node115-vendor-inventory"
assert pin["version"] == dep["version"] == "0.16.1"
assert dep["default-features"] is False and dep["features"] == ["rustc-dep-of-std"]
assert pin["checksum"] == json.loads((vendor / "archive-checksums.json").read_text())["hashbrown-0.16.1"]
rlib, = lib.glob("libhashbrown-*.rlib")
assert digest(rlib.read_bytes()) == "75d56b8dd998cc62c8cf54474f27842b809c7f58bcdf395942d28af66711faf3"
print(rlib.name, digest(rlib.read_bytes()), "archive", pin["checksum"])

with tempfile.TemporaryDirectory(dir="work") as tmp:
    subprocess.run(rust + ["-O", "-Clto=thin", "-Csave-temps", "-Clinker=true",
                           "--out-dir", tmp, str(packet / "probe.rs")], check=True)

    def obj(pattern):
        path, = Path(tmp).glob(pattern)
        return ELFFile(BytesIO(path.read_bytes()))

    probe = obj("probe.probe.*.o")
    hb = obj("probe.hashbrown-*.o")


def payload(o, sym):
    i = sym["st_value"]
    return o.get_section(sym["st_shndx"]).data()[i:i + sym["st_size"]]


def relocs(o, section):
    r = o.get_section_by_name(".rela" + section)
    syms = o.get_section(r["sh_link"])
    return [(e["r_offset"], e["r_info_type"], e["r_addend"], syms.get_symbol(e["r_info_sym"]))
            for e in r.iter_relocations()]


clone, = [s for s in probe.iter_sections() if s.name.startswith(".text.") and "5clone" in s.name]
code = clone.data()
refs = relocs(probe, clone.name)
assert len(code) == 319 and len(refs) == 8
symtab = hb.get_section_by_name(".symtab")
msg, loc = [symtab.get_symbol_by_name(r[3].name)[0] for r in refs[:2]]
pathref, = relocs(hb, hb.get_section(loc["st_shndx"]).name)
assert pathref[:3] == (0, 1, 0)
path = payload(hb, pathref[3])
assert path == b"/rust/deps/hashbrown-0.16.1/src/raw/mod.rs\0"
assert payload(hb, loc) == struct.pack("<QQII", 0, 42, 37, 40)
assert payload(hb, msg) == b"Hash table capacity overflow"
assert payload(probe, refs[3][3]) == b"\xff" * 16
for addr, data in [(0x43acee, path), (0x49bd80, payload(hb, msg)), (0x450150, b"\xff" * 16)]:
    assert read(addr, len(data), ".rodata") == data
assert read(0x641cc98, 24, ".data.rel.ro") == payload(hb, loc)
print("Location 0x641cc98 -> 0x43acee", path[:-1].decode(), "37:40")

windows = {w["start"]: w for w in json.loads(Path("research/catalogue/byte-coverage.json").read_bytes())["windows"]
           if w["target"] == "node115"}
dyn = {a: (info, value) for a, info, value in struct.iter_unpack("<QQQ", sections[".rela.dyn"].data())}
assert dyn[0x641cc98] == (8, 0x43acee)
got = sections[".got"]
slots = {a: pair for a, pair in dyn.items() if got["sh_addr"] <= a < got["sh_addr"] + got["sh_size"]}
bindings = [0x49bd80, 0x641cc98, 0x64df6b8, 0x450150, 0x64df480, 0x64df590, 0x64df508, 0x64df490]
helpers = {2: (0x1680e80, "panic_fmt"), 4: (0x6355830, "_rjem_malloc"),
           5: (0x63577f0, "_rjem_mallocx"), 7: (0x141e251, "handle_alloc_error")}
for i, (va, name) in helpers.items():
    w = windows[va]
    assert w["raw_equal"] and w["relocation_qualified"] and w["label"].endswith(name)
    assert digest(read(va, w["end"] - va)) == w["target_body_sha256"]
    assert refs[i][3].name.endswith(name)
    assert [k for k, v in slots.items() if v == (8, va)] == [bindings[i]]
    print(hex(bindings[i]), "->", hex(va), name, w["id"])
info, add = slots[bindings[6]]
assert (info & 0xffffffff, add) == (6, 0)
assert sections[".dynsym"].get_symbol(info >> 32).name == refs[6][3].name == "memcpy"


def link(start, body, rows, destinations):
    out = bytearray(body)
    for (pos, kind, addend, symbol), dest in zip(rows, destinations, strict=True):
        assert kind == (9 if dest in slots else 2) and addend == -4
        assert out[pos:pos + 4] == bytes(4)
        struct.pack_into("<i", out, pos, dest + addend - (start + pos))
    return bytes(out)


target = read(base, len(code))
linked = link(base, code, refs, bindings)
print("clone", hex(base), "object", digest(code), "linked", digest(linked))
print("fields", " ".join(f"{p:x}->{a:x}" for (p, *_), a in zip(refs, bindings)))
assert (packet / "linked.hex").read_text() == linked.hex() + "\n"
def compare(candidate):
    if candidate != linked:
        raise ValueError("linked body mismatch")


compare(target)
print("object differences", sum(a != b for a, b in zip(code, target)), "linked differences 0")

with open("work/index/node-115-fde.tsv") as f:
    fdes = {int(r["start_va"], 16): (int(r["end_va"], 16), int(r["fde_va"], 16))
            for r in csv.DictReader(f, delimiter="\t")}
starts = sorted(fdes)
cs = Cs(CS_ARCH_X86, CS_MODE_64)
cs.detail = True


def owner(pc):
    a = starts[bisect.bisect_right(starts, pc) - 1]
    end, entry = fdes[a]
    delta, size = struct.unpack("<iI", read(entry + 8, 8, ".eh_frame"))
    assert entry + 8 + delta == a <= pc < end == a + size
    return a, end


a, end = owner(base)
assert a == base and end == base + len(target)
ins = {i.address: i for i in cs.disasm(target, base)}
todo, seen = [base], set()
while todo:
    pc = todo.pop()
    if pc in seen:
        continue
    i = ins[pc]
    seen.add(pc)
    if i.group(CS_GRP_JUMP):
        assert i.operands[0].type == X86_OP_IMM
        todo.append(i.operands[0].imm)
    if i.mnemonic != "jmp" and not i.group(CS_GRP_RET) and pc - base not in (0x69, 0x139):
        todo.append(pc + i.size)
assert seen == ins.keys() and sum(i.size for i in ins.values()) == len(code)
print("FDE", hex(a), hex(end), "reachable instructions", len(seen))
for call in (0x387995c, 0x38be4b4, 0x38be84c):
    start, stop = owner(call)
    op = next(i for i in cs.disasm(read(start, stop-start), start) if i.address == call)
    assert op.mnemonic == "call" and op.operands[0].imm == base
    print("caller", hex(start), "call", hex(call))

# Compare the published hashbrown panic tail across its sysroot Location xrefs.
overflow, = [s for s in hb.iter_sections() if s.name.startswith(".text.") and s.name.endswith("capacity_overflow")]
tail = overflow.data()[11:]
rows = [(p-11, k, add, sym) for p, k, add, sym in relocs(hb, overflow.name)]
assert len(tail) == 25 and [r[3].name for r in rows] == [r[3].name for r in refs[:3]]
text = sections[".text"].data()
counts = Counter()
owners = set()
for match in re.finditer(b"\x48\x8d\x15", text):
    p = match.start()
    pc = sections[".text"]["sh_addr"] + p
    if pc + 7 + struct.unpack_from("<i", text, p+3)[0] != bindings[1]:
        continue
    start, stop = owner(pc)
    assert start <= pc-7 and pc+18 <= stop
    assert read(pc-7, 25) == link(pc-7, tail, rows, bindings[:3])
    assert pc-7 in {i[0] for i in cs.disasm_lite(read(start, stop-start), start)}
    owners.add(start)
    w = windows.get(start, {})
    counts[w.get("dependency", "missing")] += 1
    print(f"{start:x} {pc-7:x}", w.get("id", "-"))
print("owners", len(owners), "tails", sum(counts.values()), dict(counts))
assert len(owners) == sum(counts.values()) == 72

for off, label in [(0x28, "overflow branch"), (0x9e, "malloc to mallocx")]:
    bad = bytearray(target)
    if off == 0x28:
        assert bad[off] == 0x70
        bad[off] ^= 1
    else:
        struct.pack_into("<i", bad, off, bindings[5] - (base + off + 4))
    try:
        compare(bytes(bad))
    except ValueError:
        print("rejected", label, hex(base + off))
    else:
        raise AssertionError(label)
