"""Static #115 RwLock object and final-link replay. Run from repository root."""
import csv
import io
import json
import struct
import subprocess
from hashlib import sha256
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")

root = Path("research/work-items")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
commit = "59807616e1fa2540724bfbac14d7976d7e4a3860"
raw = Path("artifacts/node/115/hl-node").read_bytes()
assert sha256(raw).hexdigest() == digest
elf = ELFFile(io.BytesIO(raw))
vendor = json.loads((root / "RE-002-node115-vendor-inventory/inventory.json").read_text())
facts = json.loads((root / "RE-002-build-provenance/provenance-115.json").read_text())
census = json.loads((root / "RE-002-node115-std-census/census.json").read_text())
assert vendor["target"]["sha256"] == facts["sha256"] == census["target"]["sha256"] == digest
assert [f["value"] for f in facts["facts"] if f["key"] == "rustc.commit_path"] == [commit]
comment = elf.get_section_by_name(".comment").data()
assert ("rustc version " + vendor["rustc"]).encode() in comment
assert ("Linker: LLD " + vendor["lld"]).encode() in comment
print("node", digest, vendor["rustc"], "LLD", vendor["lld"])
print("inventory forks", [f["directory"] for f in vendor["forks"]])

run = subprocess.check_output
assert commit.encode() in run(["rustc", "+1.95.0", "-Vv"])
lib = Path(run(["rustc", "+1.95.0", "--print", "target-libdir"]).decode().strip())


def archive(crate):
    path, = lib.glob("lib" + crate + "-*.rlib")
    h = sha256(path.read_bytes()).hexdigest()
    assert h == next(i["sha256"] for i in census["inputs"] if i["file"] == path.name)
    member, = [m for m in run(["ar", "t", path]).decode().splitlines() if m.endswith(".o")]
    obj = run(["ar", "p", path, member])
    print(path.name, h, member, sha256(obj).hexdigest())
    return ELFFile(io.BytesIO(obj))


std, core = archive("std"), archive("core")
read, wake, panic, fmt, unwind = 0x5c844a0, 0x5c847a0, 0x1680e60, 0x1680e80, 0x5c826c0
functions = {
    read: (std, "6RwLock14read_contended"),
    wake: (std, "6RwLock22wake_writer_or_readers"),
    panic: (core, "9panicking5panic"),
    fmt: (core, "9panicking9panic_fmt"),
    unwind: (std, "17rust_begin_unwind"),
}
symbols = {}
for obj in (std, core):
    for s in obj.get_section_by_name(".symtab").iter_symbols():
        if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]:
            for va, (owner, suffix) in functions.items():
                if owner is obj and s.name.endswith(suffix):
                    assert va not in symbols
                    symbols[va] = s

with open("work/index/node-115-fde.tsv") as f:
    rows = {int(r["start_va"], 16): r for r in csv.DictReader(f, delimiter="\t")
            if int(r["start_va"], 16) in functions}


def data(section, va, size):
    sec = elf.get_section_by_name(section)
    off = va - sec["sh_addr"]
    assert 0 <= off <= sec["sh_size"] - size
    pos = sec["sh_offset"] + off
    return raw[pos:pos + size]


rela = elf.get_section_by_name(".rela.dyn")
dyn = elf.get_section(rela["sh_link"])
relative, imports = {}, {}
got = elf.get_section_by_name(".got")
for slot, info, add in struct.iter_unpack("<QQq", rela.data()):
    if info == 8:
        relative[slot] = add
    elif info & 0xffffffff == 6 and add == 0:
        imports[slot] = dyn.get_symbol(info >> 32).name

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def reachable(body, start):
    ins = {i.address: i for i in md.disasm(body, start)}
    todo, seen = [start], {}
    while todo:
        pc = todo.pop()
        if pc in seen or pc == start + len(body):
            continue
        i = seen[pc] = ins[pc]
        if i.group(cs.CS_GRP_JUMP):
            if i.mnemonic == "jmp" and i.operands[0].type == cs.CS_OP_MEM:
                assert pc == wake + 0xb1
                continue
            assert i.operands[0].type == cs.CS_OP_IMM
            todo.append(i.operands[0].imm)
        if i.mnemonic not in ("ret", "jmp", "ud2"):
            todo.append(pc + i.size)
    return seen


def relocations(obj, sec):
    table = obj.get_section_by_name(".rela" + sec.name)
    symtab = obj.get_section(table["sh_link"])
    for r in table.iter_relocations():
        yield r["r_offset"], r["r_info_type"], r["r_addend"], symtab.get_symbol(r["r_info_sym"])


def compare(expected, actual):
    if expected != actual:
        raise ValueError("byte mismatch")


for va, (obj, suffix) in functions.items():
    sym = symbols[va]
    sec = obj.get_section(sym["st_shndx"])
    code = bytearray(sec.data())
    assert sym["st_value"] == 0 and sym["st_size"] == len(code)
    row = rows[va]
    fde = int(row["fde_va"], 16)
    length, back, delta, size = struct.unpack("<IIiI", data(".eh_frame", fde, 16))
    assert length >= 12 and fde + 4 - back == int(row["cie_va"], 16) == 0xca6ed8
    assert data(".eh_frame", 0xca6ed8 + 8, 9) == bytes.fromhex("01 7a 52 00 01 78 10 01 1b")
    assert fde + 8 + delta == va and size == len(code) == int(row["size"])
    actual = data(".text", va, size)
    live = reachable(actual, va)
    fields = list(relocations(obj, sec))
    print(hex(va), suffix, "FDE", hex(fde), size, "reachable", len(live),
          "raw differing bytes", sum(a != b for a, b in zip(code, actual)))
    if va in (read, wake):
        record, = [r for r in census["records"] if r["start"] == va]
        assert record["symbol"] == sym.name and record["target_body_sha256"] == sha256(actual).hexdigest()
        assert [r["offset"] for r in record["relocations"]] == [r[0] for r in fields]
    for off, kind, add, ref in fields:
        assert add == -4 and kind in (2, 9)
        i, = [i for i in live.values() if i.address + i.disp_offset == va + off]
        assert i.disp_size == 4 and i.address + i.size == va + off + 4
        assert i.operands[-1].mem.base == cs.x86.X86_REG_RIP
        if kind == 9:
            if va == read and off in (75, 82):
                reg, pc = {75: ("r12", 0x5c845c1), 82: ("r13", 0x5c845c9)}[off]
                assert i.mnemonic == "mov" and i.op_str.startswith(reg + ",")
                assert (live[pc].mnemonic, live[pc].op_str) == ("call", reg)
            else:
                assert i.mnemonic == ("jmp" if va == wake and off == 0xb3 else "call")
            if ref.name in ("syscall", "__errno_location"):
                dest, = [s for s, name in imports.items() if name == ref.name]
                label = ref.name
            elif va == unwind:
                assert "panic_handler" in ref.name
                dest = i.address + i.size + i.disp
                print("  unresolved beyond wrapper", hex(dest), "->", hex(relative[dest]), ref.name)
                continue
            else:
                callee, = [a for a, s in symbols.items() if s.name == ref.name]
                dest, = [s for s, a in relative.items() if a == callee and
                         got["sh_addr"] <= s <
                         got["sh_addr"] + got["sh_size"]]
                label = ref.name + " -> " + hex(callee)
        else:
            assert i.mnemonic == "lea"
            target = obj.get_section(ref["st_shndx"])
            payload = target.data()
            assert ref["st_value"] == 0
            if target.name.startswith(".rodata"):
                assert len(payload) == 36 and i.op_str.startswith("rdi,")
                dest = {read: 0x9493b8, wake: 0x9493dc}[va]
                compare(payload, data(".rodata", dest, len(payload)))
                label = payload.decode()
            else:
                assert len(payload) == 24 and i.op_str.startswith("rdx,")
                dest = {read: 0x64c3398, wake: 0x64c33b0}[va]
                compare(payload, data(".data.rel.ro", dest, 24))
                (at, typ, bias, file_sym), = relocations(obj, target)
                assert (at, typ) == (0, 1)
                n, line, col = struct.unpack("<QII", payload[8:])
                pos = bias + file_sym["st_value"]
                path = obj.get_section(file_sym["st_shndx"]).data()[pos:pos+n]
                compare(path, data(".rodata", relative[dest], n))
                assert commit.encode() in path
                label = f"{relative[dest]:#x} {path.decode()}:{line}:{col}"
        print(f"  +{off:#x} type={kind} -> {dest:#x}", label)
        struct.pack_into("<i", code, off, dest + add - (va + off))
    if va == unwind:
        assert len(fields) == 1 and fields[0][0] == size - 4
        compare(code[:-4], actual[:-4])
    else:
        compare(code, actual)
    if va in (read, wake):
        assert len(fields) == 5
        off = fields[2][0]
        corrupt = bytearray(actual)
        other = 0x9493dc if va == read else 0x9493b8
        struct.pack_into("<i", corrupt, off, other - (va + off + 4))
        try:
            compare(code, corrupt)
        except ValueError:
            print("  rejected redirected message", hex(other))
        else:
            raise AssertionError("accepted swapped diagnostic")
print("PASS")
