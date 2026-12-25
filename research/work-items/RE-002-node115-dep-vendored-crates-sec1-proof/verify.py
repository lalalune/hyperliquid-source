"""Offline sec1 tag -> Debug relocation replay. Run from checkout root."""
import csv
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess

import capstone
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.dwarf.structs import DWARFStructs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

root = Path(__file__).resolve().parent.parent
out = Path("work/sec1-build")
deps = out / "release/deps"
node = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(node).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest, "capstone", capstone.__version__, "elftools", elftools.__version__)
for command in (["rustc", "+1.95.0", "-V"], ["ld", "-v"]):
    print(subprocess.check_output(command, text=True).strip())
inv = json.loads((root / "RE-002-node115-vendor-inventory/inventory.json").read_text())
facts = json.loads((root / "RE-002-build-provenance/provenance-115.json").read_text())
row, = [r for r in inv["vendored"] if r["directory"] == "sec1"]
fact, = [f for f in facts["facts"] if f["key"] == "crate.z_vendor_dir"
         and f["value"]["dir"] == "sec1"]
assert row["source_files"] == ["src/point.rs"]
assert row["version_in_path"] is fact["value"]["version_in_path"] is None
marker = b"z_vendor/sec1/src/point.rs"
assert node.count(marker) == 1 and node.index(marker) == int(fact["evidence"]["file_offset"], 16)
print("unversioned", marker.decode(), hex(node.index(marker)))
elf = ELFFile(io.BytesIO(node))
loads = [s for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
rel = {a: v for a, t, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
       if t == 8}
eh = elf.get_section_by_name(".eh_frame")
frames = CallFrameInfo(io.BytesIO(eh.data()), eh["sh_size"], eh["sh_addr"],
                       DWARFStructs(True, 32, 8), for_eh_frame=True)
with open("work/index/node-115-fde.tsv") as f:
    index = {int(r["start_va"], 16): (int(r["size"]), int(r["fde_va"], 16))
             for r in csv.DictReader(f, delimiter="\t")}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def read(a, n):
    for s in loads:
        off = a - s["p_vaddr"]
        if 0 <= off <= s["p_filesz"] - n:
            i = s["p_offset"] + off
            return node[i:i+n]
    raise ValueError(hex(a))


def body(a):
    n, va = index[a]
    entry = frames._parse_entry_at(va - eh["sh_addr"])
    assert entry["initial_location"] == a and entry["address_range"] == n
    return read(a, n)


def unique(data):
    ro = elf.get_section_by_name(".rodata")
    assert ro.data().count(data) == 1
    return ro["sh_addr"] + ro.data().index(data)


def section(e, name):
    return e.get_section_by_name(name)


def reloc(e, sec):
    syms = section(e, ".symtab")
    result = {}
    for r in section(e, ".rela" + sec.name).iter_relocations():
        s = syms.get_symbol(r["r_info_sym"])
        part = e.get_section(s["st_shndx"]) if isinstance(s["st_shndx"], int) else None
        result[r["r_offset"]] = (r["r_info_type"], r["r_addend"], s.name, part, s["st_value"])
    return result


obj, = deps.glob("point_probe-*.point_probe-*.o")
core, = deps.glob("point_probe-*.core-*.o")
probe = ELFFile(io.BytesIO(obj.read_bytes()))
std = ELFFile(io.BytesIO(core.read_bytes()))
fmt, = [s for s in probe.iter_sections() if s.name.startswith(".text.") and "sec1..error" in s.name]
tag, = [s for s in probe.iter_sections() if s.name.startswith(".text._ZN11point_probe3tag")]
tr = reloc(probe, tag)
vt, loc = tr[40][3], tr[47][3]
assert tr[33][3].data() == b"invalid tag" and "unwrap_failed" in tr[61][2]
assert reloc(probe, vt)[24][3].name == fmt.name
assert struct.unpack_from("<II", loc.data(), 16) == (193, 37)
print("probe tag", tag.data().hex(), "relocs", [(i, *v[:2]) for i, v in tr.items()])
fr = reloc(probe, fmt)
assert all(t in (2, 4) and add == -4 for t, add, *_ in fr.values())
table, asn, point, version, crypto, _, helper, _, _, h2, _, _ = [v[3] for v in fr.values()]
assert helper.name == h2.name and helper.name.startswith(".text._ZN42_")
hr = reloc(probe, helper)
print("Debug object", fmt.data().hex())
print("helper object", helper.data().hex(), "relocs", [(i, *v[:2]) for i, v in hr.items()])
switch = reloc(probe, table)
assert list(switch) == [0, 4, 8, 12]
assert all(t == 2 and sec.name == fmt.name for t, _, _, sec, _ in switch.values())
arms = [r[1] - i for i, r in switch.items()]
print("switch PC32 addends", [r[1] for r in switch.values()], "arms", arms)
assert set(arms) <= {i.address for i in md.disasm(fmt.data(), 0)}

# Select helper candidates from all same-sized unwind starts, without either call field.
keep = [i for i in range(len(helper.data())) if not any(k <= i < k+4 for k in hr)]


def helper_match(a):
    code = body(a)
    if any(code[i] != helper.data()[i] for i in keep):
        return False
    for i, word in [(34, b"Error"), (63, b"kind"), (103, b"position")]:
        if read(a+i+4+struct.unpack_from("<i", code, i)[0], len(word)) != word:
            return False
    return True


helpers = [a for a, (n, _) in index.items() if n == len(helper.data()) and helper_match(a)]
print("DER Debug candidates", list(map(hex, helpers)), "retained", len(keep))
assert len(helpers) == 2
windows = {w["start"]: w for w in json.loads(Path("research/catalogue/byte-coverage.json").read_text())
           ["windows"] if w["start"] in {0x1686bd0, 0x1686b70, 0x168aa10, 0x16a1ba0, 0x5c0bca0}}
# Resolve imported core symbols in the defining ThinLTO object.
symbols = {s.name: s for s in section(std, ".symtab").iter_symbols() if s["st_shndx"] != "SHN_UNDEF"}
imports = {}
for i, (_, _, name, sec, _) in fr.items():
    if sec is None:
        sym = symbols[name]
        imports[i] = std.get_section(sym["st_shndx"])
pad = imports[318]
methods = reloc(std, pad)
assert list(methods) == [24, 32, 40]
slots = [0x1686bd0, 0x1686b70, 0x168aa10]
for addr, method, name in zip(slots, methods.values(), ["write_str", "write_char", "write_fmt"]):
    assert method[:2] == (1, 0) and name in method[2] and "PadAdapter" in method[2]
    w = windows[addr]
    assert w["raw_equal"] and name in w["label"] and "PadAdapter" in w["label"]
    assert hashlib.sha256(body(addr)).hexdigest() == w["target_body_sha256"]
pad_va, = [a-24 for a in rel if [rel.get(a+i) for i in (0, 8, 16)] == slots
           and read(a-24, 24) == pad.data()[:24]]
print("PadAdapter", hex(pad_va), "methods", list(map(hex, slots)))
punct = b"".join(imports[k].data() for k in (363, 189, 248))
comma = unique(punct)
close = unique(imports[386].data() + b"]attempted to finish")
extern = {363: comma, 189: comma+2, 248: comma+3, 386: close, 318: pad_va}
for i, addr in extern.items():
    data = imports[i].data()
    assert read(addr, len(data)) == data
    print("core", i, hex(addr), data.hex())


def caller(a, site):
    ins = list(md.disasm(body(a), a))
    k, = [j for j, i in enumerate(ins) if i.address == site]
    group = ins[k:k+6]
    assert [i.mnemonic for i in group] == ["lea"]*4 + ["mov", "call"]
    assert [i.op_str.split(",")[0] for i in group[:5]] == ["rdi", "rcx", "r8", "rdx", "esi"]
    assert group[4].operands[1].imm == 11
    refs = []
    for i in group[:3] + group[-1:]:
        assert i.operands[-1].mem.base == capstone.x86.X86_REG_RIP
        refs.append(i.address + i.size + i.disp)
    msg, v, l, got = refs
    assert read(msg, 11) == b"invalid tag" and rel[got] == 0x1680c30
    assert read(v, 32) == vt.data() and read(l+8, 16) == struct.pack("<QII", 55, 193, 37)
    assert read(rel[l], 55).endswith(marker)
    print("caller", hex(a), hex(site), "msg/vtable/location/GOT", list(map(hex, refs)),
          "Debug", hex(rel[v+24]))
    return msg, rel[v+24]


def link(layout):
    lines = [f"{fr[i][2]} = {addr:#x};" for i, addr in extern.items()]
    lines.append("SECTIONS {")
    for addr, (name, sec) in sorted(layout.items()):
        lines.append(f'.{name} {addr:#x} : {{ KEEP({obj}("{sec.name}")) }}')
    # Only .debug_body and .switch_table are assessed. Isolate unused input sections.
    lines.extend([". = 0x10000000;", ".text : { *(.text*) } .rodata : { *(.rodata*) } .data ALIGN(4096) : { *(.data*) }",
                  ".tdata : { *(.tdata*) } .tbss : { *(.tbss*) }",
                  "/DISCARD/ : { *(.eh_frame*) }", "}"])
    script = out / "place.ld"
    script.write_text("\n".join(lines))
    dest = out / "placed.elf"
    subprocess.run(["ld", "--no-relax", "--gc-sections", "--unresolved-symbols=ignore-all", "-T", script,
                    "-o", dest, obj, *sorted(x for x in deps.glob(obj.name.split(".")[0]+".*.o") if x != obj)], check=True)
    built = ELFFile(io.BytesIO(dest.read_bytes()))
    for addr, (name, _) in layout.items():
        assert section(built, "."+name)["sh_addr"] == addr
    return section(built, ".debug_body").data(), section(built, ".switch_table").data()


def check_cfg(code, a):
    ins = {i.address: i for i in md.disasm(code, a)}
    assert sum(i.size for i in ins.values()) == len(code)
    seen, todo = set(), [a]
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        seen.add(pc)
        i = ins[pc]
        if i.group(capstone.CS_GRP_JUMP):
            if i.operands[0].type == capstone.x86.X86_OP_IMM:
                todo.append(i.operands[0].imm)
            elif pc == a+30:
                assert i.op_str == "rcx"
                todo.extend(a+x for x in arms)
            else:
                assert i.mnemonic == "jmp" and i.op_str == "rax"
            if i.mnemonic == "jmp":
                continue
        if i.mnemonic != "ret":
            todo.append(pc+i.size)
    assert seen == set(ins)
    print("reachable instructions", len(seen))


def check_switch(data, a, t):
    return [t + x - a for x in struct.unpack("<4i", data)] == arms


first = caller(0x16a22e0, 0x16a2433)
second = caller(0x5c172c0, 0x5c17ba6)
assert second == caller(0x5c386f0, 0x5c38830)
for msg, a in [first, second]:
    # Find a table by relative arm spacing and absolute arm destinations.
    ro = elf.get_section_by_name(".rodata")
    data = ro.data()
    t, = [ro["sh_addr"]+i for i in range(0, len(data)-15, 4)
          if struct.unpack_from("<i", data, i)[0] + ro["sh_addr"]+i == a+arms[0]
          and check_switch(data[i:i+16], a, ro["sh_addr"]+i)]
    c = msg + len(b"invalid tag")
    assert read(c, 26) == crypto.data()+point.data()+version.data()
    off = fr[67][4]
    asn_va = unique(asn.data()[off:off+4])
    h, other = sorted(helpers, key=lambda x: abs(x-a))
    layout = {a: ("debug_body", fmt), t: ("switch_table", table), h: ("der", helper),
              asn_va-off: ("pool", asn), c: ("crypto", crypto),
              c+6: ("point", point), c+19: ("version", version)}
    linked, jumps = link(layout)
    assert jumps == read(t, 16) and check_switch(jumps, a, t)
    corrupt = bytes([jumps[0] ^ 1]) + jumps[1:]
    assert not check_switch(corrupt, a, t)
    actual = body(a)
    assert len(actual) == len(linked) == len(fmt.data()) == 408
    raw = sum(x == y for x, y in zip(actual, fmt.data()))
    w = windows[a]
    assert hashlib.sha256(actual).hexdigest() == w["target_body_sha256"]
    if a == first[1]:
        prior = root / "RE-002-node115-thinlto-wave4-census"
        meta, blob = "census.json", "bodies.bin"
    else:
        prior = root / "RE-002-i3929-vendor-wave3-peer-relocations"
        meta, blob = "comparison.json", "placed.bin"
    record, = [r for r in json.loads((prior / meta).read_text())["records"] if r["start"] == a]
    start = record["source_offset"]
    baseline = (prior / blob).read_bytes()[start:start+408]
    assert hashlib.sha256(baseline).hexdigest() == record["source_body_sha256"]
    changes = [i for i in range(408) if actual[i] != baseline[i]]
    assert changes == w["raw_difference_offsets"] and 408-len(changes) == w["raw_equal_bytes"]
    print("prior differences", changes)
    print(w["id"], "registry", w["raw_equal_bytes"], "object", raw, "linked",
          sum(x == y for x, y in zip(actual, linked)), "of", len(actual))
    print("linked", linked.hex(), "switch", jumps.hex())
    destinations = {19: t, 67: asn_va, 118: c+6, 143: c+19, 168: c, 217: h, 338: h, **extern}
    assert destinations.keys() == fr.keys()
    for i, dest in sorted(destinations.items()):
        assert a+i+4+struct.unpack_from("<i", linked, i)[0] == dest
        print(i, "PC32" if fr[i][0] == 2 else "PLT32", "-4", hex(dest), linked[i:i+4].hex())
    assert actual == linked
    check_cfg(actual, a)
    layout[other] = layout.pop(h)
    swapped, _ = link(layout)
    diff = [i for i in range(408) if swapped[i] != actual[i]]
    assert {i for i in (217, 338) if swapped[i:i+4] != actual[i:i+4]} == {217, 338}
    assert set(diff) <= set(range(217, 221)) | set(range(338, 342))
    print("rejected switch bit 0 and alternate helper", hex(other), "diff", diff)
