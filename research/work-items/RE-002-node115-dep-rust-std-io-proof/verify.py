"""Offline link replay for RE-002 #3929. Run from the repository root."""
import io
import json
import struct
import subprocess
from hashlib import sha256
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

BASE = 0x5cab3b0
ROOT = Path("research/work-items")
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
node = Path("artifacts/node/115/hl-node").read_bytes()
assert sha256(node).hexdigest() == NODE
elf = ELFFile(io.BytesIO(node))
print("RE-002 #3929 node115", NODE)


def packet(path):
    return json.loads((ROOT / ("RE-002-" + path)).read_text())


prov = packet("build-provenance/provenance-115.json")
vendor = packet("node115-vendor-inventory/inventory.json")
census = packet("node115-std-census/census.json")
assert prov["sha256"] == vendor["target"]["sha256"] == census["target"]["sha256"] == NODE
stamp = "rustc version " + vendor["rustc"]
comment = elf.get_section_by_name(".comment").data()
for value in (stamp, "Linker: LLD " + vendor["lld"]):
    assert value.encode() in comment
    assert any(str(f["value"]).startswith(value) for f in prov["facts"])
assert not any(x["directory"] in ("std", "rust-std") for k in ("vendored", "forks")
               for x in vendor[k])
commit = next(f["value"] for f in prov["facts"] if f["key"] == "rustc.commit_path")
assert commit == "59807616e1fa2540724bfbac14d7976d7e4a3860"
print(stamp, "LLD", vendor["lld"], commit)

lib = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "target-libdir"],
                                   text=True).strip())
records = {r["start"]: r for r in census["records"]}
objects = {}
for addr in (BASE, 0x1681990):
    r = records[addr]
    archive = lib / r["rlib"]
    digest = sha256(archive.read_bytes()).hexdigest()
    assert digest == next(i["sha256"] for i in census["inputs"] if i["file"] == archive.name)
    print(archive.name, digest)
    data = subprocess.check_output(["ar", "p", archive, r["member"]])
    objects[archive.name] = ELFFile(io.BytesIO(data))
std, core = objects.values()

segments = [p for p in elf.iter_segments() if p["p_type"] == "PT_LOAD"]


def read(va, size):
    p, = [p for p in segments if 0 <= va - p["p_vaddr"] <= p["p_filesz"] - size]
    off = va - p["p_vaddr"] + p["p_offset"]
    return node[off:off + size]


def fde(va, size):
    # Both CIEs specify signed pcrel sdata4 for initial_location.
    row = next(line.split() for line in Path("work/index/node-115-fde.tsv").open()
               if line.startswith(hex(va) + "\t"))
    pos, cie = (int(x, 16) for x in row[4:6])
    length, delta, rel, span = struct.unpack("<IIiI", read(pos, 16))
    assert length >= 12 and pos + 4 - delta == cie
    assert pos + 8 + rel == va and span == size == int(row[2])
    assert cie in (0xca6ed8, 0x103d604)
    if cie == 0xca6ed8:
        assert read(cie + 8, 9) == b"\x01zR\0\x01\x78\x10\x01\x1b"
    else:
        assert read(cie + 8, 6) == b"\x01zPLR\0" and read(cie + 24, 1) == b"\x1b"
    if va == BASE:
        print("FDE", hex(pos), hex(va), hex(va + span))


def body(obj, name, va):
    sym, = obj.get_section_by_name(".symtab").get_symbol_by_name(name)
    section = obj.get_section(sym["st_shndx"])
    raw = section.data()
    assert sym["st_value"] == 0 and len(raw) == sym["st_size"]
    fde(va, len(raw))
    target = read(va, len(raw))
    if va in records:
        assert sha256(raw).hexdigest() == records[va]["source_body_sha256"]
        assert sha256(target).hexdigest() == records[va]["target_body_sha256"]
    relas = obj.get_section_by_name(".rela" + section.name)
    fields = {}
    for rel in relas.iter_relocations():
        symbol = obj.get_section(relas["sh_link"]).get_symbol(rel["r_info_sym"])
        key = symbol.name or obj.get_section(symbol["st_shndx"]).name
        assert rel["r_addend"] == -4 and rel["r_info_type"] in (2, 4, 9)
        fields[rel["r_offset"]] = (rel["r_info_type"], key)
    mask = {i + j for i in fields for j in range(4)}
    assert all(a == b or i in mask for i, (a, b) in enumerate(zip(raw, target)))
    print("body", hex(va), len(raw), "outside fields", len(raw)-len(mask), name)
    return raw, fields


raw, fields = body(std, records[BASE]["symbol"], BASE)
assert len(fields) == 15 and len(raw) == 421
dest = {}
for va in (0x1681990, 0x1680e80, 0x5c93b50, 0x5c93ad0, 0x5ca9820, 0x1680b70):
    if va in records:
        name = records[va]["symbol"]
        obj = objects[records[va]["rlib"]]
    else:
        name = "_RNvNtCsgEmfK2I1SDS_4core4cell22panic_already_borrowed"
        obj = core
    body(obj, name, va)
    dest[name] = va

relative = {}
imports = {}
got = elf.get_section_by_name(".got")
dynsym = elf.get_section_by_name(".dynsym")
versions = {a["vna_other"]: a.name for _, aux in
            elf.get_section_by_name(".gnu.version_r").iter_versions() for a in aux}
for table in (".rela.dyn", ".rela.plt"):
    for r in elf.get_section_by_name(table).iter_relocations():
        kind, slot = r["r_info_type"], r["r_offset"]
        if kind == 8:
            relative[slot] = r["r_addend"]
        if kind in (6, 7):
            idx = r["r_info_sym"]
            name = dynsym.get_symbol(idx).name
            if (name, kind) in (("memcpy", 6), ("_Unwind_Resume", 7)):
                version = versions[elf.get_section_by_name(".gnu.version").get_symbol(idx)["ndx"]]
                assert (kind, version) == {"memcpy": (6, "GLIBC_2.14"),
                                           "_Unwind_Resume": (7, "GCC_3.0")}[name]
                imports[name] = slot
                print("import", name, version, hex(slot))


def slot_for(va):
    slot, = [s for s, value in relative.items() if value == va and
             got["sh_addr"] <= s < got["sh_addr"] + got["sh_size"]]
    return slot


def rip(insn):
    return insn.address + insn.size + insn.disp


md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
for caller, site in [(0x5ca5c20, 0x5ca5c30), (0x5cad090, 0x5cad126)]:
    name = records[caller]["symbol"]
    _, refs = body(std, name, caller)
    call = next(md.disasm(read(site, 6), site))
    assert call.mnemonic == "call" and rip(call) == slot_for(BASE)
    assert refs[site + call.disp_offset - caller] == (9, records[BASE]["symbol"])
    print("xref", hex(site), hex(rip(call)), hex(BASE))


def data_address(key):
    section = std.get_section_by_name(key)
    content = section.data()
    if key.startswith(".rodata."):
        # This literal alone occurs many times. Require both adjacent constants.
        prefix = key.rsplit(".", 1)[0]
        before, after = [std.get_section_by_name(prefix + n).data() for n in (".150", ".154")]
        context = before + content + after
        ro = elf.get_section_by_name(".rodata")
        assert ro.data().count(context) == 1
        print("literal", content, "copies", ro.data().count(content), "unique context")
        return ro["sh_addr"] + ro.data().index(context) + len(before)
    relas = std.get_section_by_name(".rela" + key)
    r, = relas.iter_relocations()
    assert r["r_info_type"] == 1 and r["r_offset"] == 0
    sym = std.get_section(relas["sh_link"]).get_symbol(r["r_info_sym"])
    size, line, col = struct.unpack("<QII", content[8:])
    start = sym["st_value"] + r["r_addend"]
    path = std.get_section(sym["st_shndx"]).data()[start:start+size]
    assert commit.encode() in path
    print("location", path.decode(), line, col)
    data = elf.get_section_by_name(".data.rel.ro")
    va, = [s for s, value in relative.items()
           if 0 <= s - data["sh_addr"] <= data["sh_size"] - 24 and read(s, 24) == content
           and read(value, size) == path]
    return va


plt = elf.get_section_by_name(".plt")
stubs = (next(md.disasm(read(i, 6), i)) for i in
         range(plt["sh_addr"] + 16, plt["sh_addr"] + plt["sh_size"], 16))
unwind, = [i.address for i in stubs if i.mnemonic == "jmp" and
           rip(i) == imports["_Unwind_Resume"]]
linked = bytearray(raw)
for off, (kind, name) in fields.items():
    if kind == 2:
        address = data_address(name)
    elif kind == 4:
        address = unwind if name == "_Unwind_Resume" else dest[name.removeprefix(".text.")]
    else:
        address = imports[name] if name == "memcpy" else slot_for(dest[name])
    struct.pack_into("<i", linked, off, address - (BASE + off) - 4)
    print(hex(off), kind, name, hex(address), linked[off:off+4].hex())


def compare(candidate):
    diff = [i for i, (a, b) in enumerate(zip(linked, candidate)) if a != b]
    if len(linked) != len(candidate) or diff:
        raise ValueError(diff)


target = read(BASE, len(raw))
compare(target)
insns = list(md.disasm(target, BASE))
starts = {i.address for i in insns}
assert sum(i.size for i in insns) == len(target)
edges = [(i.address, i.operands[0].imm) for i in insns if i.group(cs.CS_GRP_JUMP)]
assert all(dst in starts for _, dst in edges)
assert (0x5cab52f, 0x5cab43c) in edges and (0x5cab456, 0x5cab46e) in edges
print("CFG", len(insns), "instructions", len(edges), "internal jumps")
different = [i for i, (a, b) in enumerate(zip(raw, target)) if a != b]
assert len(different) == 48
print("raw diff", different)
print("linked", len(linked), sha256(linked).hexdigest(), "differences 0")
for label, off in [("redirect flush -1", 0x8d), ("newline comparison", 0xa5)]:
    corrupt = bytearray(target)
    corrupt[off] ^= 1
    try:
        compare(corrupt)
    except ValueError as error:
        assert error.args == ([off],)
        print("rejected", label, hex(off))
    else:
        raise AssertionError(label)
