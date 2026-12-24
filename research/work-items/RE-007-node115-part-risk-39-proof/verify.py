"""Run from repository root. Only the independent Rust crate is built."""
from pathlib import Path
import hashlib
import io
import struct
import subprocess

import capstone
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

ADD = 0x3c093d0
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
build = Path("work/r39")
command = ["cargo", "+1.95.0", "rustc", "--manifest-path",
           "src/node115-risk-question-add/Cargo.toml", "--target-dir", str(build),
           "--offline", "--locked", "--release", "--bin", "risk_question_add",
           "-j2", "--", "-C", "save-temps"]
subprocess.run(command, check=True)
print(subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
image = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(image).hexdigest() == SHA
print("node #115", SHA)
elf = ELFFile(io.BytesIO(image))
sections = [s for s in elf.iter_sections() if s["sh_flags"] & 2 and s["sh_type"] != "SHT_NOBITS"]


def read(a, n):
    s, = [s for s in sections if s["sh_addr"] <= a and a+n <= s["sh_addr"]+s["sh_size"]]
    i = a - s["sh_addr"] + s["sh_offset"]
    return image[i:i+n]


rows = {}
for line in Path("work/index/node-115-fde.tsv").read_text().splitlines()[1:]:
    a, end, n, section, f, cie, *_ = line.split()
    if section == ".text":
        rows[int(a, 16)] = int(n), int(f, 16), int(cie, 16)


def extent(a):
    n, f, cie = rows[a]
    size, back, delta, length = struct.unpack("<IIiI", read(f, 16))
    assert size >= 13 and f+4-back == cie and f+8+delta == a and length == n
    assert read(cie+4, 4) == bytes(4) and b"\x1b" in read(cie, 24)
    return n


md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def decode(a):
    ins = list(md.disasm(read(a, extent(a)), a))
    assert sum(i.size for i in ins) == extent(a)
    return ins


def show(i):
    print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)


def calls(ins):
    return [i for i in ins if i.mnemonic == "call" and i.bytes[0] == 0xe8]


def dest(i):
    show(i)
    return i.operands[0].imm


# STT_SECTION relocations refer to the same single-function sections.
symbols = {}
for path in sorted((build/"release/deps").glob("*.risk_question_add.*rcgu.o")):
    obj = ELFFile(io.BytesIO(path.read_bytes()))
    table = obj.get_section_by_name(".symtab")
    for sym in table.iter_symbols():
        if not sym["st_size"] or not isinstance(sym["st_shndx"], int):
            continue
        sec = obj.get_section(sym["st_shndx"])
        if sym["st_value"] or sym["st_size"] != sec.data_size:
            continue
        rel = obj.get_section_by_name(".rela"+sec.name)
        fields = []
        for r in rel.iter_relocations() if rel else []:
            t = table.get_symbol(r["r_info_sym"])
            name = t.name or obj.get_section(t["st_shndx"]).name.removeprefix(".text.")
            fields.append((r["r_offset"], r["r_info_type"], r["r_addend"], name))
        symbols[sym.name] = sec.data(), fields


def one(seq):
    item, = seq
    return item


entry = one(k for k in symbols if "11add_outcome17h" in k)
raw, fields = symbols[entry]
assert len(raw) == extent(ADD) == 446 and len(fields) == 8
print("object", entry, raw.hex())


def symbol(token):
    return one(k for _, _, _, k in fields if token in k)


def candidates(k):
    b, rr = symbols[k]
    assert all(kind in (2, 4, 9) and add == -4 for _, kind, add, _ in rr)
    skip = {o+j for o, *_ in rr for j in range(4)}
    hits = []
    for a, (n, *_) in rows.items():
        if n != len(b) or a < ADD+len(raw) and a+n > ADD:
            continue
        data = read(a, extent(a))
        if all(i in skip or x == y for i, (x, y) in enumerate(zip(b, data))):
            hits.append(a)
    print("helper", k, len(b), "RELA offsets", [r[0] for r in rr],
          "FDE matches", [hex(x) for x in hits])
    return hits


lookup = one(candidates(symbol("12get_index_of")))
vacants = candidates(symbol("12insert_entry"))
clones = candidates(symbol("Question"))
# Question creation also inserts the reverse association at Book +0x48.
app = decode(0x3c07ba0)
ac = calls(app)
clone = dest(one(i for i in ac if i.operands[0].imm in clones))
setup = one(i for i in app if i.mnemonic == "lea" and i.op_str == "rbp, [r12 + 0x48]")
show(setup)
hash_call, insert_call = [i for i in ac if i.address > setup.address][:2]
hash_va, insert = dest(hash_call), dest(insert_call)
assert sum(i.operands[0].imm == hash_va for i in ac) == 2
assert (extent(hash_va), extent(insert)) == (371, 924)
# The first tree is dropped on the second clone's unwind path.
cc = calls(decode(clone))
drop = dest(one(i for i in cc if i.operands[0].imm in rows and extent(i.operands[0].imm) == 139))
relative = {a: v for a, t, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if t == 8}


def identify_reader(a):
    visitor = calls(decode(a))
    assert dest(one(i for i in visitor if i.operands[0].imm == drop)) == drop
    insertion = dest(one(i for i in visitor if i.operands[0].imm in vacants))
    conversion = dest(one(i for i in visitor if rows.get(i.operands[0].imm, (0,))[0] == 114))
    table = one(i for i in decode(conversion) if i.mnemonic == "lea" and
                i.op_str.startswith("rax, [rip") and i.address+i.size+i.disp+24 in relative)
    show(table)
    va = table.address+table.size+table.disp
    formatter = relative[va+24]
    fmt = decode(formatter)
    string = one(i for i in fmt if i.mnemonic == "lea" and i.op_str.startswith("rsi, [rip"))
    length = one(i for i in fmt if i.mnemonic == "mov" and i.op_str.startswith("edx, "))
    show(string)
    show(length)
    ptr = string.address+string.size+string.disp
    label = read(ptr, length.operands[1].imm)
    print("reader", hex(a), "vtable", hex(va), "formatter", hex(formatter), hex(ptr), label)
    return label, insertion


readers = dict(identify_reader(a) for a in (0x2fce8f0, 0x2fced70))
vacant = readers[b"tuple struct Outcome"]
assert vacant != readers[b"tuple struct Perp"]
for token in ("4hash17", "11insert_full"):
    for _, _, _, k in fields:
        if token in k:
            print("local helper length", token, len(symbols[k][0]))

# Independently registered IndexMap lookup supplies the bounds-check pair.
peer = decode(0x4717860)
lea = one(i for i in peer if i.mnemonic == "lea" and i.op_str.startswith("rdx, [rip"))
panic = peer[-1]
assert panic.mnemonic == "call" and panic.bytes[:2] == b"\xff\x15"
show(lea)
show(panic)
loc = lea.address+lea.size+lea.disp
got = panic.address+panic.size+panic.disp
assert extent(relative[got]) == 61
record, refs = symbols[symbol("anon.")]
assert len(record) == 24 and record[16:] == read(loc+16, 8)
off, kind, addend, filename = one(refs)
assert (off, kind, addend) == (0, 1, 0)
path = symbols[filename][0]
target_path = read(relative[loc], int.from_bytes(read(loc+8, 8), "little"))
path = path[:int.from_bytes(record[8:16], "little")]
assert path.endswith(b"indexmap-2.10.0/src/map.rs") and target_path.endswith(b"/indexmap/src/map.rs")
print("Location", hex(loc), struct.unpack("<II", record[16:]), "path lengths", len(path), len(target_path),
      "panic slot", hex(got), "function", hex(relative[got]))

bindings = {"4hash17": hash_va, "12get_index_of": lookup, "12insert_entry": vacant,
            "11insert_full": insert, "Question": clone, "anon.": loc, "panic_bounds_check": got}


def link(mapping):
    result = bytearray(raw)
    for o, kind, add, name in fields:
        token = one(t for t in mapping if t in name)
        assert kind == {"anon.": 2, "panic_bounds_check": 9}.get(token, 4)
        assert add == -4 and raw[o:o+4] == bytes(4)
        struct.pack_into("<i", result, o, mapping[token]+add-(ADD+o))
    return bytes(result)


placed = link(bindings)
for o, kind, add, name in fields:
    print("RELA", hex(o), kind, add, name, "=>", placed[o:o+4].hex())
print("placed", placed.hex())
# First read of the subject body for comparison.
target = read(ADD, len(raw))
wave = Path("research/work-items/RE-007-i3916-risk-relocations-wave1/placed.bin").read_bytes()
prior = wave[11555:11555+len(raw)]
assert prior == raw[:-4]+placed[-4:]
for label, data in (("raw", raw), ("wave1", prior), ("linked", placed)):
    diff = [i for i, (x, y) in enumerate(zip(data, target)) if x != y]
    print(label, len(data)-len(diff), "/", len(data), "differences", diff)
assert placed == target
instructions = decode(ADD)
starts = {i.address for i in instructions}
for i in instructions:
    if i.group(capstone.CS_GRP_JUMP):
        assert i.operands[0].imm in starts
    if i.mnemonic == "call" or i.mnemonic.startswith("j") or 0x3c09445 <= i.address < 0x3c09465 or i.address == 0x3c09555:
        show(i)
assert [i.operands[0].imm for i in calls(instructions)] == [hash_va, lookup, vacant, hash_va, insert, clone]
for token, alternatives in (("12insert_entry", vacants), ("Question", clones)):
    wrong = [a for a in alternatives if a != bindings[token]]
    assert wrong and all(link({**bindings, token: a}) != target for a in wrong)
    print("rejected other matching FDEs", token, len(wrong))


def check_body(data):
    if data != placed:
        raise ValueError("body differs from independent placement")


check_body(target)
vacant_call = calls(instructions)[2]
edge = one(i for i in instructions if i.mnemonic == "je" and
           i.operands[0].imm == vacant_call.address + vacant_call.size)
bad = bytearray(target)
bad[edge.address-ADD+1] ^= 1  # JE -> JNE, same destination, opposite duplicate decision
try:
    check_body(bad)
except ValueError:
    print("rejected corrupt duplicate branch", hex(edge.address), "JE -> JNE")
else:
    raise AssertionError("accepted corrupted input")
