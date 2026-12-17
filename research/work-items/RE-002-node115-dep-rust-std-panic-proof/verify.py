"""Static ELF replay. Run from the repository root with Python assertions enabled."""
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

if not __debug__:
    sys.exit("assertions required")

here = Path(__file__).resolve().parent
node = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(node.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-002 #3929 node #115", digest)
print("Python", sys.version.split()[0], "capstone", cs.__version__, "pyelftools", elftools.__version__)
elf = ELFFile(node.open("rb"))
rust = ["rustc", "+1.95.0"]
version = subprocess.check_output(rust + ["-vV"], text=True)
commit = "59807616e1fa2540724bfbac14d7976d7e4a3860"
assert commit in version and "host: x86_64-unknown-linux-gnu" in version
print(version.strip())
inventory = json.loads((here.parent / "RE-002-node115-vendor-inventory/inventory.json").read_text())
facts = json.loads((here.parent / "RE-002-build-provenance/provenance-115.json").read_text())["facts"]
assert inventory["target"]["sha256"] == digest
assert any(f["key"] == "rustc.commit_path" and f["value"] == commit for f in facts)
comment = elf.get_section_by_name(".comment").data()
assert ("rustc version " + inventory["rustc"]).encode() in comment
assert ("Linker: LLD " + inventory["lld"]).encode() in comment
assert b"/rustc/" + commit.encode() in elf.get_section_by_name(".rodata").data()
print("fork directories", [x["directory"] for x in inventory["forks"]])
lib = Path(subprocess.check_output(rust + ["--print", "target-libdir"], text=True).strip())
for crate in ("std", "alloc", "core"):
    archive, = lib.glob("lib" + crate + "-*.rlib")
    print(archive.name, hashlib.sha256(archive.read_bytes()).hexdigest())

dwarf = elf.get_dwarf_info()
eh = dwarf.eh_frame_sec
frames = CallFrameInfo(eh.stream, eh.size, eh.address, dwarf.structs, for_eh_frame=True)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ro = elf.get_section_by_name(".rodata")
pool = ro.data()
relative = {a: v for a, t, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
            if t == 8}


def read(va, size):
    offset, = elf.address_offsets(va, size)
    elf.stream.seek(offset)
    return elf.stream.read(size)


def body(va, record, size):
    fde = frames._parse_entry_at(record - eh.address)
    assert (fde["initial_location"], fde["address_range"]) == (va, size)
    data = read(va, size)
    ops = list(md.disasm(data, va))
    assert sum(i.size for i in ops) == size
    print(f"FDE {record:#x} [{va:#x},{va+size:#x}) {len(ops)} instructions")
    return data, ops


def destination(obj, section, field):
    reloc, = [r for r in obj.get_section_by_name(".rela" + section).iter_relocations()
              if r["r_offset"] == field]
    assert reloc["r_info_type"] == 1 and reloc["r_addend"] == 0
    sym = obj.get_section_by_name(".symtab").get_symbol(reloc["r_info_sym"])
    assert sym["st_value"] == 0
    return obj.get_section(sym["st_shndx"]).name


def link(obj, name, va, widths, constants):
    code = bytearray(obj.get_section_by_name(name).data())
    rels = list(obj.get_section_by_name(".rela" + name).iter_relocations())
    assert [r["r_offset"] for r in rels] == list(widths)
    for r in rels:
        pos = r["r_offset"]
        assert r["r_info_type"] == 2 and r["r_addend"] == -4
        sym = obj.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
        start = sym["st_value"]
        data = obj.get_section(sym["st_shndx"]).data()[start:start + widths[pos]]
        assert len(data) == widths[pos] and constants.count(data) == 1, "unique constant"
        addr = ro["sh_addr"] + constants.index(data)
        struct.pack_into("<i", code, pos, addr + r["r_addend"] - (va + pos))
        print(f"  PC32 +{pos:#x} -> {addr:#x} {data.hex()}")
    return bytes(code)


def compare(code, actual):
    assert code == actual, "linked mismatch"
    print(f"  exact {len(code)}/{len(actual)} sha256={hashlib.sha256(code).hexdigest()}")


def reject(fn, reason):
    try:
        fn()
    except AssertionError as err:
        if str(err) != reason:
            raise
        print("control rejected:", reason)
    else:
        raise ValueError("accepted corruption")


def build(tmp, fp):
    out = Path(tmp) / "payload.o"
    args = rust + ["--crate-type=lib", "--emit=obj", "-O", "-Cforce-frame-pointers=" + fp]
    print(*args, "payload.rs")
    subprocess.run(args + [str(here / "payload.rs"), "-o", str(out)], check=True)
    return ELFFile(out.open("rb"))


_, caller = body(0x5c9b059, 0x13cd048, 355)
call, = [i for i in caller if i.address == 0x5c9b0a0]
assert call.mnemonic == "call" and call.operands[0].mem.base == cs.x86.X86_REG_RIP
got = call.address + call.size + call.disp
va = 0x5c9b290
assert relative[got] == va
print(f"call {call.address:#x} -> RELATIVE {got:#x} -> {va:#x}")
actual, ops = body(va, 0xfe25c0, 134)
edges = [(i.mnemonic, i.operands[0].imm - va) for i in ops if i.group(cs.CS_GRP_JUMP)]
assert edges == [("je", 104), ("jne", 113), ("jmp", 125)]
assert all(va + off in {i.address for i in ops} for _, off in edges)
assert [(i.address - va, i.op_str) for i in ops if i.mnemonic == "call"] == [(25, "r14"), (68, "r14")]
assert ops[-1].mnemonic == "ret"
print("branch destinations relative", edges)
with tempfile.TemporaryDirectory(dir="work") as tmp:
    obj = build(tmp, "yes")
    widths = {0x25: 16, 0x50: 16, 0x74: 12}
    linked = link(obj, ".text.classify", va, widths, pool)
    compare(linked, actual)
    prior = (here.parent / "RE-002-node115-std-panic-payload-source/offline-log.txt").read_text()
    old = "c6ef77a544a98655cf6879a90fc88443"
    current = read(0x454c30, 16).hex()
    assert f"source {old}, target {current}" in prior and old != current
    print("prior rebuilt String", old, "occurrences in .rodata", pool.count(bytes.fromhex(old)))
    damaged = bytearray(actual)
    damaged[0x50] ^= 1
    reject(lambda: compare(linked, damaged), "linked mismatch")
    corrupt = bytearray(pool)
    corrupt[0x454c30 - ro["sh_addr"]] ^= 1
    reject(lambda: link(obj, ".text.classify", va, widths, corrupt), "unique constant")
    witness = destination(obj, ".data.rel.ro.OWNED", 8)
    framed = destination(obj, witness, 24)
    framed_size = obj.get_section_by_name(framed)["sh_size"]
    assert framed_size == 19
    print("framed owned type_id", framed_size, "bytes vs target 14")
    obj.stream.close()
    obj = build(tmp, "no")
    for label, table, method, record in [
        ("BORROWED", 0x64c3e20, 0x5ca55f0, 0xfe29ac),
        ("OWNED", 0x64c4120, 0x5ca55e0, 0xfe2998),
    ]:
        vt = destination(obj, ".data.rel.ro." + label, 8)
        func = destination(obj, vt, 24)
        assert "type_id" in func
        header = obj.get_section_by_name(vt).data()[8:24]
        assert read(table + 8, 16) == header and relative[table + 24] == method
        print(f"{label} table {table:#x} size/align {struct.unpack('<QQ', header)} +24 -> {method:#x}")
        target, insns = body(method, record, 14)
        assert [i.mnemonic for i in insns] == ["mov", "movups", "movups", "ret"]
        compare(link(obj, func, method, {6: 16}, pool), target)
    obj.stream.close()
