"""Offline RE-002 hashbrown 0.16.1 caller replay, from repository root."""
from hashlib import sha256
from pathlib import Path
import json
import struct
import sys
import tarfile
import tomllib

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM, X86_REG_RIP
from elftools.dwarf.callframe import CallFrameInfo
from elftools.common.utils import struct_parse
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

root = Path(__file__).resolve().parent.parent
inv = root / "RE-002-node115-vendor-inventory"
lane = root / "RE-002-node115-indexmap-hashbrown-wave21-census/harness/hb16"
crate = "hashbrown-0.16.1"
node = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert sha256(node.read_bytes()).hexdigest() == digest
print("node115", digest)
lock = tomllib.loads((lane / "Cargo.lock").read_text())
pins = {p["name"] + "-" + p["version"]: p["checksum"]
        for p in lock["package"] if "checksum" in p}
assert pins[crate] == json.loads((inv / "archive-checksums.json").read_text())[crate]
archive = Path(sys.argv[2])
assert sha256(archive.read_bytes()).hexdigest() == pins[crate]
with tarfile.open(archive) as tar:
    src = tar.extractfile(crate + "/src/raw/mod.rs").read()
print("hashbrown", pins[crate], "raw/mod.rs", sha256(src).hexdigest())
print("lru-0.16.3", pins["lru-0.16.3"])
stream = node.open("rb")
elf = ELFFile(stream)
sec = elf.get_section_by_name
ro = sec(".rodata")
storage = sec(".data.rel.ro")
path = b"/home/ubuntu/hl/code_Mainnet/z_vendor/hashbrown-0.16.1/src/raw/mod.rs"
inventory = json.loads((inv / "inventory.json").read_text())
assert [v["source_files"] for v in inventory["vendored"]
        if v["directory"] == crate] == [["src/raw/mod.rs"]]
facts = json.loads((root / "RE-002-build-provenance/provenance-115.json").read_text())
fact, = [f for f in facts["facts"] if f["key"] == "crate.z_vendor_dir"
         and f["value"]["dir"] == crate]
suffix = path[path.index(b"z_vendor"):]
assert ro.data().count(suffix) == fact["evidence"]["occurrences"] == 1
file_va = ro["sh_addr"] + ro.data().index(path)
assert ro["sh_offset"] + ro.data().index(suffix) == int(fact["evidence"]["file_offset"], 16)
assert b"rustc version 1.95.0 (59807616e 2026-04-14)" in sec(".comment").data()
assert b"LLD 22.1.2" in sec(".comment").data()
relative = {a: v for a, k, v in struct.iter_unpack("<QQq", sec(".rela.dyn").data()) if k == 8}
data = storage.data()


def record(a):
    return struct.unpack_from("<QII", data, a - storage["sh_addr"] + 8)


locations = {a: record(a)[1:] for a, v in relative.items() if v == file_va
             and storage["sh_addr"] <= a <= storage["sh_addr"] + len(data) - 24
             and record(a)[0] == len(path)}
score, = [r for r in json.loads((inv / "source-coordinate-results.json").read_text())
          ["comparisons"] if r["public_archive"] == r["recorded_directory"] == crate]
coords = set(locations.values())
assert len(coords) == score["coordinates"] == score["inside_line"] == 24
assert all(0 < c <= len(src.splitlines()[l-1]) for l, c in coords)
print("file", hex(file_va), "descriptors", len(locations), "coordinates", len(coords))
for line, col in [(2676, 9), (2692, 9), (225, 43)]:
    print(line, col, src.splitlines()[line-1].decode().strip())

# Indexed offsets are hints. Parse the actual .eh_frame records, including CIEs.
dwarf = elf.get_dwarf_info()
eh = dwarf.eh_frame_sec
frames = CallFrameInfo(eh.stream, eh.size, eh.address, dwarf.structs, True)
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
text = sec(".text")
bodies, ins = {}, {}
wrapper, first, helper = 0x24ae7b0, 0x24e7690, 0x2a349b0
outer, second, cleanup = 0x5a8bec0, 0x4ecece0, 0x4ef9360
for va, hint, size in [(wrapper, 0x1114d98, 168), (first, 0xd1b068, 362),
                       (helper, 0xd79b18, 156), (outer, 0x13aad3c, 552),
                       (second, 0xf33b50, 362), (cleanup, 0xf355ac, 156)]:
    fde = frames._parse_entry_at(hint - eh.address)
    assert (fde["initial_location"], fde["address_range"]) == (va, size)
    stream.seek(text["sh_offset"] + va - text["sh_addr"])
    bodies[va] = body = stream.read(size)
    decoded = list(md.disasm(body, va))
    assert sum(i.size for i in decoded) == size
    starts = {i.address for i in decoded}
    edges = [i.operands[0].imm for i in decoded if i.group(CS_GRP_JUMP)
             and i.operands[0].type == X86_OP_IMM]
    assert set(edges) <= starts
    ins.update({i.address: i for i in decoded})
    print("FDE", hex(hint), hex(va), size, "branches", len(edges),
          "lsda", hex(fde.lsda_pointer or 0), sha256(body).hexdigest())


def rip(a):
    i = ins[a]
    op, = [o for o in i.operands if o.type == 3 and o.mem.base == X86_REG_RIP]
    return a + i.size + op.mem.disp


for site, dest in [(0x24ae7bf, first), (0x24ae845, helper),
                   (0x5a8bed2, second), (0x5a8c04c, cleanup)]:
    i = ins[site]
    assert i.mnemonic == "call" and i.operands[0].imm == dest
    print("call", hex(site), hex(dest))
assert ins[0x5a8bec8].op_str == "r15, [rbx + 0x6c0]"
assert ins[0x5a8becf].op_str == "rdi, r15"
assert rip(0x5a8bff6) == rip(0x4ef93c8)
assert rip(0x5a8bfff) == rip(0x4ef93e2)
assert rip(0x5a8bf21) == 0x64df4a0

# Collect actual saved ThinLTO object definitions, including cross-CGU constants.
objects = {}
definitions = {}
for f in sorted(Path(sys.argv[1]).glob("*bin_hb16-*lib_hb16*.rcgu.o.rcgu.o")):
    with f.open("rb") as h:
        obj = ELFFile(h)
        syms = obj.get_section_by_name(".symtab")
        for sym in syms.iter_symbols():
            idx = sym["st_shndx"]
            if isinstance(idx, int) and sym.name.startswith("anon."):
                definitions[sym.name] = obj.get_section(idx).data()
        for section in obj.iter_sections():
            name = section.name
            if not name.startswith(".text."):
                continue
            role = next((r for r, part in [("wrapper", "lib_hb16..Holder"),
                                            ("drop", "Drop$GT$4drop17h"),
                                            ("table", "16drop_inner_table17h")]
                         if part in name), None)
            if not role or (role == "drop" and "lru..LruCache" not in name):
                continue
            rels = obj.get_section_by_name(".rela" + name)
            fields = []
            for r in rels.iter_relocations():
                sym = syms.get_symbol(r["r_info_sym"])
                idx = sym["st_shndx"]
                local = obj.get_section(idx).data() if isinstance(idx, int) else None
                fields.append((r["r_offset"], r["r_info_type"], r["r_addend"], sym.name, local))
            assert role not in objects
            objects[role] = section.data(), fields

slots = {"_rjem_sdallocx": 0x64df4a0, "panic_in_cleanup": 0x64df4c0,
         "panic_const_add_overflow": 0x64df520, "panic_const_sub_overflow": 0x64df848,
         "memset": 0x64df750}
for label, slot in slots.items():
    print("slot", label, hex(slot), hex(relative[slot]) if slot in relative else "dynamic")
for section, slot, label in [(".rela.dyn", 0x64df750, "memset"),
                             (".rela.plt", 0x64ee178, "_Unwind_Resume")]:
    rel, = [r for r in sec(section).iter_relocations() if r["r_offset"] == slot]
    assert sec(".dynsym").get_symbol(rel["r_info_sym"]).name == label
stream.seek(next(elf.address_offsets(0x63f0a50)))
plt = next(md.disasm(stream.read(6), 0x63f0a50))
assert plt.mnemonic == "jmp" and plt.address + plt.size + plt.disp == 0x64ee178
empty = [a for a, v in relative.items() if v == 0x450150
         and storage["sh_addr"] <= a <= storage["sh_addr"] + len(data) - 32
         and data[a-storage["sh_addr"]+8:a-storage["sh_addr"]+32] == bytes(24)]
assert ro.data()[0x450150-ro["sh_addr"]:0x450160-ro["sh_addr"]] == b"\xff"*16
print("empty candidates", len(empty))


def check_differences(va, linked, target):
    assert len(linked) == len(target)
    diff = [i for i, (a, b) in enumerate(zip(linked, target)) if a != b]
    if diff != (list(range(78, 93)) if va == second else []):
        raise ValueError(f"unexpected differences at {hex(va)}: {diff}")
    return diff


def replay(role, va, anchor):
    raw, fields = objects[role]
    target = bodies[va]
    assert len(raw) == len(target) and len(fields) == 9
    linked = bytearray(raw)
    report = []
    for off, kind, addend, name, local in fields:
        if kind == 9:
            dest, = [v for k, v in slots.items() if k in name]
        elif kind == 4:
            dest, = [v for k, v in [("lru..LruCache", first), ("drop_inner_table", helper),
                                    ("_Unwind_Resume", 0x63f0a50)] if k in name]
        else:
            assert kind == 2
            value = local if local is not None else definitions[name]
            if len(value) == 32:
                assert value == bytes(32)
                candidates = empty
            else:
                assert len(value) == 24
                coord = struct.unpack_from("<II", value, 16)
                candidates = [a for a, pair in locations.items() if pair == coord]
            dest = min(candidates, key=lambda a: abs(a-anchor))
        assert raw[off:off+4] == bytes(4)
        struct.pack_into("<i", linked, off, dest + addend - (va + off))
        report.append(f"{off}/{kind}/{addend}/{dest:x}")
    diff = check_differences(va, linked, target)
    print(role, hex(va), "object", sha256(raw).hexdigest(),
          "raw equal", sum(a == b for a, b in zip(raw, target)),
          "placed equal", len(raw)-len(diff), "diff", diff)
    print(" ".join(report))
    return linked


replay("table", helper, rip(0x2a34a18))
replay("table", cleanup, rip(0x5a8bff6))
replay("drop", first, 0x6431990)
placed = replay("drop", second, rip(0x5a8bff6))
for buf in [placed, bodies[second]]:
    seq = list(md.disasm(buf[78:93], second+78))
    print(buf[78:93].hex(), [(i.mnemonic, i.op_str) for i in seq])
x, y = placed[78:93], bodies[second][78:93]
assert x[:9] == y[6:] and x[9:] == y[:6]
exact = replay("wrapper", wrapper, rip(0x2a34a18))
for off in range(len(exact)):
    bad = bytearray(bodies[wrapper])
    bad[off] ^= 1
    try:
        check_differences(wrapper, exact, bad)
    except ValueError:
        continue
    raise AssertionError(f"accepted corruption at {off}")
print("wrapper single-bit corruptions rejected", len(exact))
bad = bytearray(bodies[wrapper])
struct.pack_into("<i", bad, 150, cleanup - (wrapper + 154))
try:
    check_differences(wrapper, exact, bad)
except ValueError as error:
    print("wrong 156-byte cleanup rejected", error)
else:
    raise AssertionError("accepted alternate cleanup")

# Both LSDAs omit LPStart and use a ULEB128 call-site table. Its first
# record covers the LRU call. Refuse a different encoding or action.
for base, hint, call, landing, final in [
    (wrapper, 0x1114d98, 0x24ae7bf, 0x24ae82e, 0x24ae845),
    (outer, 0x13aad3c, 0x5a8bed2, 0x5a8c035, 0x5a8c04c),
]:
    lsda = frames._parse_entry_at(hint - eh.address).lsda_pointer
    stream.seek(next(elf.address_offsets(lsda)))
    header = stream.read(5)
    assert header[:2] == b"\xff\x9b" and header[2] < 128 and header[3] == 1
    assert 4 <= header[4] < 128
    start, count, pad, action = [struct_parse(dwarf.structs.the_Dwarf_uleb128, stream)
                                 for _ in range(4)]
    assert base + start <= call and call + ins[call].size <= base + start + count
    assert action == 0 and base + pad == landing
    pc = landing
    while pc < final:
        assert ins[pc].mnemonic in ("mov", "lea", "add")
        pc += ins[pc].size
    assert pc == final
    print("LSDA", hex(lsda), "call", hex(call), "pad", hex(landing), "cleanup", hex(final))
