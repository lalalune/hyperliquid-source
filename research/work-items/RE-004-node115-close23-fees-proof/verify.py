"""Offline RE-004 #3913. Predict address fields before reading either reader."""
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("run without -O")
here = Path(__file__).resolve().parent
pair = here.parent / "RE-004-fees-rolling-pair"
twins = here.parent / "RE-004-node115-rolling-window-twins"
sha = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
image = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(image).hexdigest() == sha
elf = ELFFile(io.BytesIO(image))
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
print("node115", sha, "capstone", cs.__version__, "pyelftools", elftools.__version__)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
with open("work/index/node-115-fde.tsv") as stream:
    index = {int(r["start_va"], 16): r for r in csv.DictReader(stream, delimiter="\t")}


def read(addr, size):
    off, = elf.address_offsets(addr, size)
    return image[off:off+size]


def frame(addr, size):
    row = index[addr]
    ptr = int(row["fde_va"], 16)
    _, back, delta, n = struct.unpack("<IIiI", read(ptr, 16))
    assert ptr+4-back == int(row["cie_va"], 16)
    assert (ptr+8+delta, n) == (addr, size)
    assert int(row["end_va"], 16) == addr+size and row["section"] == ".text"
    return ptr - elf.get_section_by_name(".eh_frame")["sh_addr"]


# MIT decoder from the repository's RE-004-fees-rolling-pair/census.py.
def unwind(elf, offset, length, pc):
    sec = elf.get_section_by_name(".eh_frame")
    info = CallFrameInfo(io.BytesIO(sec.data()), sec.data_size, sec["sh_addr"],
                         elf.get_dwarf_info().structs, for_eh_frame=True)
    fde = info._parse_entry_at(offset)
    assert fde["address_range"] == length and fde.lsda_pointer is None
    base = fde["initial_location"]
    if pc is not None:
        assert base == pc
    rows = []
    for row in fde.get_decoded().table:
        assert row["cfa"].expr is None
        regs = {str(k): [v.type, v.arg] for k, v in row.items() if isinstance(k, int)}
        rows.append([row["pc"]-base, row["cfa"].reg, row["cfa"].offset, regs])
    return rows


def build(folder):
    # Keep the original manifest depth for vendored relative paths.
    for item in ("Cargo.toml", "Cargo.lock"):
        shutil.copy(pair/item, folder)
    shutil.copytree(pair/"l1_map", folder/"l1_map")
    shutil.copytree(twins/"src", folder/"src")
    command = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-j2"]
    print(*command, "RUSTFLAGS=-C save-temps")
    env = dict(os.environ, RUSTFLAGS="-C save-temps",
               CARGO_TARGET_DIR=str(folder.resolve()/"target"))
    subprocess.run(command, cwd=folder, env=env, check=True, stdout=subprocess.DEVNULL)
    objects = {}
    for path in (folder/"target/release/deps").glob("fees_window_pair.*.o"):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        syms = obj.get_section_by_name(".symtab")
        for s in syms.iter_symbols():
            if not s["st_size"] or not (s.name.startswith("rolling_") or "16binary_search_by" in s.name):
                continue
            idx = s["st_shndx"]
            sec = obj.get_section(idx)
            code = sec.data()
            assert obj["e_type"] == "ET_REL" and s["st_info"]["type"] == "STT_FUNC"
            assert s["st_value"] == 0 and s["st_size"] == len(code)
            rel = obj.get_section_by_name(".rela"+sec.name)
            fields = []
            if rel:
                assert rel["sh_info"] == idx
                for r in rel.iter_relocations():
                    sym = syms.get_symbol(r["r_info_sym"])
                    label = sym.name or obj.get_section(sym["st_shndx"]).name
                    if label.startswith(".rodata."):
                        assert obj.get_section(sym["st_shndx"]).data() == message
                    if label.startswith(".data.rel.ro."):
                        assert struct.unpack_from("<II", obj.get_section(sym["st_shndx"]).data(), 16) == (2061, 38)
                    fields.append((r["r_offset"], r["r_info_type"], r["r_addend"], label))
            ref, = [r for r in obj.get_section_by_name(".rela.eh_frame").iter_relocations()
                    if syms.get_symbol(r["r_info_sym"])["st_shndx"] == idx]
            assert (ref["r_info_type"], ref["r_addend"]) == (2, 0)
            rows = unwind(obj, ref["r_offset"]-8, len(code), None)
            assert s.name not in objects
            objects[s.name] = code, fields, rows
    return objects


message = b"`NaiveDate - TimeDelta` overflowed"
with tempfile.TemporaryDirectory(dir="work") as tmp:
    folder = Path(tmp)/"pair"
    folder.mkdir()
    objects = build(folder)
helper, = [name for name in objects if "16binary_search_by" in name]
search, empty, search_rows = objects.pop(helper)
assert len(search) == 320 and not empty
text = elf.get_section_by_name(".text")
base = text["sh_addr"]
data = text.data()
copies = [a for a in sorted(index) if int(index[a]["size"]) == len(search)
          and data[a-base:a-base+len(search)] == search]
assert len(copies) == 3
for a in copies:
    assert unwind(elf, frame(a, 320), 320, a) == search_rows
print(helper, search.hex(), "no RELA", "CFI rows", len(search_rows), *map(hex, copies))


def nearest(a):
    if not copies:
        raise ValueError('no copies to match')
    return min(copies, key=lambda x: abs(a-x))


def decode(code, a):
    ins = list(md.disasm(code, a))
    assert sum(x.size for x in ins) == len(code)
    return ins


# Learn six placements from a separate 969-byte two-lane consumer.
peer, = json.loads((pair/"census.json").read_text())["records"]
v = peer["start"]
frame(v, 969)
body = read(v, 969)
assert hashlib.sha256(body).hexdigest() == peer["target_body_sha256"]
tags = {"NaiveDate8add_days": 9, "report_overflow_ext": 9, "anon.": 2,
        ".rodata.": 2, ".data.rel.ro.": 2, "13expect_failed": 9,
        "16binary_search_by": 4}


def role(name, kind):
    key, = [t for t in tags if t in name and tags[t] == kind
            and (t != "anon." or name.startswith(t))]
    return key


bindings = {}
for r in peer["relocations"]:
    off = r["offset"]
    key = role(r["symbol"], r["kind"])
    dest = v+off+4+struct.unpack_from("<i", body, off)[0]
    assert dest == bindings.setdefault(key, dest)
assert set(bindings) == set(tags) and bindings.pop("16binary_search_by") == nearest(v)
dyn = {a: d for a, k, d in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if k == 8}
for key, size in [("NaiveDate8add_days", 556), ("report_overflow_ext", 369), ("13expect_failed", 52)]:
    dest = dyn[bindings[key]]
    frame(dest, size)
    print(key, hex(bindings[key]), "RELATIVE", hex(dest), hashlib.sha256(read(dest, size)).hexdigest())
for key, suffix, line, col in [("anon.", b"l1/src/qtys/impl_ntl.rs", 682, 1),
                               (".data.rel.ro.", b"chrono/src/naive/date/mod.rs", 2061, 38)]:
    loc = bindings[key]
    def valid_location(record):
        _, n, l, c = struct.unpack("<QQII", record)
        return (l, c) == (line, col) and read(dyn[loc], n).endswith(suffix)

    record = read(loc, 24)
    assert valid_location(record)
    corrupt = bytearray(record)
    corrupt[16] ^= 1
    assert not valid_location(corrupt)
    print(hex(loc), hex(dyn[loc]), suffix, line, col, "corrupt line rejected")
assert read(bindings[".rodata."], len(message)) == message
for a in (0x22f06c0, 0x276d1d0):
    frame(a, 753)
    calls = [x.operands[0].imm for x in decode(read(a, 753), a)
             if x.mnemonic == "call" and x.operands[0].type == cs.CS_OP_IMM]
    assert calls == [nearest(a)]
    print("peer", hex(a), "nearest", hex(calls[0]))

readers = [0x5b012a0, 0x5b015a0]
for driver in (0x54c6f10, 0x54c7b10):
    frame(driver, 3067)
    ins = decode(read(driver, 3067), driver)
    sites = [j for j, x in enumerate(ins) if x.mnemonic == "call"
             and x.operands[0].type == cs.CS_OP_IMM and x.operands[0].imm in readers]
    assert [ins[j].operands[0].imm for j in sites] == readers
    for j in sites:
        assert ins[j-1].mnemonic == "mov" and ins[j-1].op_str == "edx, 0xe"
        assert ins[j-2].op_str == "esi, ebp"
        print("14-day", hex(ins[j].address), ins[j].op_str, ins[j+1].op_str)
    assert ins[sites[0]-4].op_str == "rdi, [r15 + 0x80]"
    assert ins[sites[1]-3].op_str == "rdi, r15"
    assert ins[sites[1]+2].mnemonic == "add" and ins[sites[1]+2].op_str == "rcx, r14"


def cfg(code, a):
    nodes = {x.address: x for x in decode(code, a)}
    todo, seen = [a], set()
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        x = nodes[pc]
        seen.add(pc)
        if x.group(cs.CS_GRP_JUMP):
            assert x.operands[0].type == cs.CS_OP_IMM
            todo.append(x.operands[0].imm)
        if x.mnemonic not in ("ret", "jmp", "ud2") and pc+x.size < a+len(code):
            todo.append(pc+x.size)
    padding = set(nodes)-seen
    assert {j-a for j in padding} == {0xf8, 0x113, 0x25e}
    assert all(nodes[j].mnemonic == "nop" for j in padding)
    return len(seen)


for a, name in zip(readers, ("rolling_spot_5b012a0", "rolling_perp_5b015a0"), strict=True):
    code, fields, rows = objects[name]
    assert len(code) == 753 and len(fields) == 11
    print(name, code.hex())
    expected = {}
    covered = set()
    for off, kind, addend, label in fields:
        key = role(label, kind)
        if kind == 4:
            assert label == helper
            addr = nearest(a)
            search_off = off
        else:
            addr = bindings[key]
        assert addend == -4 and code[off:off+4] == bytes(4)
        expected[off] = struct.pack("<i", addr+addend-(a+off))
        covered.update(range(off, off+4))
        print("RELA", off, kind, addend, label, hex(addr), expected[off].hex())
    assert len(covered) == 44
    target = read(a, len(code))
    assert rows == unwind(elf, frame(a, len(code)), len(code), a)
    assert all(x == y for j, (x, y) in enumerate(zip(code, target)) if j not in covered)

    def check(candidate):
        return all(target[k:k+4] == b for k, b in candidate.items())

    assert check(expected)
    raw = sum(x == y for x, y in zip(code, target))
    assert raw == 718
    for off, word in expected.items():
        damaged = dict(expected)
        damaged[off] = bytes([word[0] ^ 1])+word[1:]
        assert not check(damaged)
    for other in copies:
        if other != nearest(a):
            wrong = dict(expected)
            wrong[search_off] = struct.pack("<i", other-(a+search_off+4))
            assert not check(wrong)
    print(hex(a), "instructions", cfg(target, a), "CFI rows", len(rows),
          "raw", raw, "nonfield 709/709 predicted 44/44 corrupt rejected 11 wrong clones rejected 2")
