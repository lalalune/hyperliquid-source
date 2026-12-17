"""Static #115 k256 lazy generator link replay. Run from repository root."""
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import re
from struct import iter_unpack, pack, unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP, CS_OP_IMM
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

packet = Path(__file__).resolve().parent
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
node = Path("artifacts/node/115/hl-node").read_bytes()
assert sha256(node).hexdigest() == digest
elf = ELFFile(BytesIO(node))
print("RE-002 #3929 node115", digest)
inventory = json.loads((packet.parent / "RE-002-node115-vendor-inventory/inventory.json").read_bytes())
facts = json.loads((packet.parent / "RE-002-build-provenance/provenance-115.json").read_bytes())["facts"]
vendor, = [v for v in inventory["vendored"] if v["directory"] == "k256"]
fact, = [f for f in facts if f["value"] == {"dir": "k256", "version_in_path": None}]
paths = list(re.finditer(rb"z_vendor/k256/([^\0]+)\0", node))
assert sorted(m[1].decode() for m in paths) == vendor["source_files"]
assert vendor["version_in_path"] is None and inventory["target"]["sha256"] == digest
assert len(paths) == fact["evidence"]["occurrences"] == 3
assert hex(paths[0].start()) == fact["evidence"]["file_offset"]
for m in paths:
    print(hex(m.start()), m[1].decode())

shim, init, closure = 0x2f33ca0, 0x2f33d90, 0x2f33de0
caller, precompute = 0x2f32c00, 0x2f265e0
panic, wait = 0x1680e80, 0x5baafe0
starts = (shim, init, closure, caller, precompute, panic, wait)
rows = {r["start"]: r for r in json.loads(Path("research/catalogue/byte-coverage.json").read_bytes())["windows"]
        if r["start"] in starts}
cs = Cs(CS_ARCH_X86, CS_MODE_64)
cs.detail = True


def read(va, size):
    offset, = elf.address_offsets(va, size)
    return node[offset:offset+size]


code = {}
ins = {}
for va in starts:
    row = rows[va]
    body = code[va] = read(va, row["bytes"])
    assert sha256(body).hexdigest() == row["target_body_sha256"]
    if va not in starts[:3]:
        assert row["raw_equal"]
    decoded = list(cs.disasm(body, va))
    assert sum(i.size for i in decoded) == len(body)
    ins.update({i.address: i for i in decoded})
    for i in decoded:
        if i.group(CS_GRP_JUMP) and i.operands[0].type == CS_OP_IMM:
            dst = i.operands[0].imm
            if va <= dst < va + len(body):
                assert dst in ins

# Decode the actual pcrel/sdata4 FDE headers, using index only as a locator.
for va, fde in zip(starts, (0xda72cc, 0xda731c, 0xda7334, 0xda7138)):
    length, back, delta, size = unpack_from("<IIiI", read(fde, 16))
    assert length >= 12 and fde + 8 + delta == va and size == len(code[va])
    assert read(fde + 4 - back, 17).hex() == "1400000000000000017a5200017810011b"

rela = list(iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()))
relative = {a: v for a, t, v in rela if t == 8}
dyn = elf.get_section_by_name(".dynsym")
memcpy, = [a for a, t, v in rela if t & 0xffffffff == 6 and dyn.get_symbol(t >> 32).name == "memcpy"]


def slot(value):
    result, = [a for a, v in relative.items() if v == value]
    return result


table = slot(shim) - 24
assert slot(closure) == table + 32
state = slot(precompute) - 0x7bd0
assert read(state, 16) == bytes(16)
print("vtable", hex(table), "state", hex(state), "precompute", hex(precompute))
for addr, expected in {
    0x2f32c96: "cmp rax, 2", 0x2f32c9a: "jne 0x2f3309d",
    0x2f330a4: "mov rsi, rdi", 0x2f330a7: "call 0x2f33d90",
    0x2f330ac: "jmp 0x2f32ca0", 0x5baafee: "mov qword ptr [rsp + 0x50], rdx",
    0x5bab064: "mov rax, qword ptr [rsp + 0x50]", 0x5bab069: "call qword ptr [rax + 0x20]",
    0x2f33e60: "mov rax, qword ptr [rcx + 0x7bd0]", 0x2f33e75: "je 0x2f33eb1",
    0x2f33e82: "call rax", 0x2f33e96: "mov edx, 0x7bc0",
}.items():
    i = ins[addr]
    assert i.mnemonic + " " + i.op_str == expected
    print(hex(addr), i.bytes.hex(), expected)
for addr, dst in [(0x2f32c8f, state), (0x2f3309d, state), (0x2f32ca0, state + 16)]:
    i = ins[addr]
    assert "rip" in i.op_str and addr + i.size + i.disp == dst

# Select one published k256 CGU by definitions, independent of object suffix.
archive = sys.argv[1]
objects = []
for member in subprocess.check_output(["ar", "t", archive], text=True).splitlines():
    if not member.endswith(".o"):
        continue
    data = subprocess.check_output(["ar", "p", archive, member])
    obj = ELFFile(BytesIO(data))
    if any("vtable.shim" in s.name and "FnOnce" in s.name for s in obj.iter_sections()):
        objects.append(obj)
obj, = objects
symbols = obj.get_section_by_name(".symtab")


def refs(section):
    rel = obj.get_section_by_name(".rela" + section.name)
    for r in rel.iter_relocations():
        yield r["r_offset"], r["r_info_type"], symbols.get_symbol(r["r_info_sym"]), r["r_addend"]


def section(sym):
    return obj.get_section(sym["st_shndx"])


def function(name):
    sym, = [s for s in symbols.iter_symbols() if name in s.name and s["st_size"]]
    assert sym["st_value"] == 0 and sym["st_size"] == section(sym).data_size
    return sym


functions = {shim: function("vtable.shim"), init: function("10initialize17h"),
             closure: function("10initialize28_")}
vt = section(next(s for _, t, s, _ in refs(section(functions[init])) if t == 2))
assert vt.data() == read(table, 40)
assert [(o, t, s.name, a) for o, t, s, a in refs(vt)] == [
    (24, 1, functions[shim].name, 0), (32, 1, functions[closure].name, 0)]


def placements(sym, kind):
    if kind == 9:
        if sym.name == "memcpy":
            return [memcpy]
        if "panic_fmt" in sym.name:
            return [slot(panic)]
        assert "initialize_or_wait" in sym.name
        return [slot(wait)]
    assert kind == 2 and sym["st_value"] == 0
    sec = section(sym)
    data = sec.data()
    if sec.name == vt.name:
        return [table]
    if sec.name.startswith(".rodata"):
        assert data == b"Lazy instance has previously been poisoned"
        return [m.start() for m in re.finditer(re.escape(data), node)]
    (off, typ, path, add), = refs(sec)
    assert (off, typ, len(data)) == (0, 1, 24)
    length, line, column = unpack_from("<QII", data, 8)
    start = path["st_value"] + add
    src = section(path).data()[start:start+length]
    assert src.endswith(b"/once_cell-1.21.4/src/lib.rs")
    target = (inventory["build_root"] + "/z_vendor/once_cell/src/lib.rs").encode()
    target_offset = node.index(target)
    assert node.count(target) == 1
    return sorted(a for a, v in relative.items() if v == target_offset and read(a + 8, 16) == pack("<QII", len(target), line, column)
                  and read(v, len(target)) == target)


def compare(candidate, expected):
    if candidate != expected:
        raise ValueError("body mismatch")


for va, sym in functions.items():
    sec = section(sym)
    raw = sec.data()
    linked = bytearray(raw)
    alternate = bytearray(raw)
    print(hex(va), rows[va]["id"], len(raw), "object", sha256(raw).hexdigest())
    for offset, kind, dest, addend in refs(sec):
        choices = placements(dest, kind)
        assert addend == -4 and raw[offset:offset+4] == bytes(4)
        print(" +%x type=%d" % (offset, kind), *map(hex, choices))
        for buf, addr in [(linked, choices[0]), (alternate, choices[-1])]:
            buf[offset:offset+4] = pack("<i", addr + addend - (va + offset))
    compare(linked, code[va])
    damaged = bytearray(code[va])
    damaged[offset] ^= 1
    try:
        compare(linked, damaged)
    except ValueError:
        pass
    else:
        raise AssertionError("accepted damaged displacement")
    differences = sum(x != y for x, y in zip(alternate, linked))
    assert differences or va == init
    print(" prior_equal", rows[va]["raw_equal_bytes"], "linked_equal", len(linked),
          "last_copy_diff", differences, "corrupt_rejected", sha256(linked).hexdigest())
