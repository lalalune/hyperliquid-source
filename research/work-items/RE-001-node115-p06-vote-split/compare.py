#!/usr/bin/env python3
"""compare.py OBJDIR [--write]: compare driver::probe::split10 with node 115 0x3673b80..0x36740bb and
driver::probe::split with 0x36740c0..0x367466d. For each: size, instruction count, bytes differing outside
relocation fields, and the node destination of every relocation field (checked against EXPECT). With
--write (split10 only, when it is equal outside relocation fields) writes bodies.bin and records.json
next to this file. MIT."""
import sys, os, re, glob, json, hashlib
import capstone
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", "..", ".."))
NODE = os.path.join(ROOT, "artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FUNCS = [("7split1017h", 0x3673B80, 0x36740BB), ("5split17h", 0x36740C0, 0x367466D)]
# symbol fragment of our relocation -> (node destination, what it is)
EXPECT = {
    "10large_next": (0x37C3960, "stand-in: btree_map::Iter::next instance 0x37c3960 (registered node115-rsc-37c3960)"),
    "21duration_from_seconds": (0x15ED960, "GOT slot of base cadence::duration_from_seconds 0x15ed960"),
    "22overflowing_add_signed": (0x162A9A0, "GOT slot of chrono NaiveTime::overflowing_add_signed 0x162a9a0"),
    "8add_days": (0x16290D0, "GOT slot of chrono NaiveDate::add_days 0x16290d0"),
    "8grow_one": (0x43BC3D0, "GOT slot of RawVec::grow_one 0x43bc3d0"),
    "_rjem_sdallocx": (0x635DE30, "GOT slot of jemalloc sdallocx 0x635de30"),
    "_Unwind_Resume": (0x63F0A50, "_Unwind_Resume@plt 0x63f0a50"),
}
data = open(NODE, "rb").read()
if not (hashlib.sha256(data).hexdigest() == SHA):
    raise AssertionError()
node = ELFFile(open(NODE, "rb"))
def off(va):
    for seg in node.iter_segments():
        if seg["p_type"] == "PT_LOAD" and seg["p_vaddr"] <= va < seg["p_vaddr"] + seg["p_filesz"]:
            return va - seg["p_vaddr"] + seg["p_offset"]
    raise KeyError(hex(va))
slots = {}
for r in node.get_section_by_name(".rela.dyn").iter_relocations():
    if r["r_info_type"] == 8:
        slots[r["r_offset"]] = r["r_addend"]
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
def find(pat):
    for f in sorted(glob.glob(os.path.join(sys.argv[1], "driver*.o"))):
        e = ELFFile(open(f, "rb"))
        for s in e.get_section_by_name(".symtab").iter_symbols():
            if pat in s.name and s["st_info"]["type"] == "STT_FUNC" and s["st_shndx"] != "SHN_UNDEF":
                return e, s
def relocations(e, s):
    out = []
    for rs in e.iter_sections():
        if isinstance(rs, RelocationSection) and rs["sh_info"] == s["st_shndx"]:
            st = e.get_section(rs["sh_link"])
            for r in rs.iter_relocations():
                out.append((r["r_offset"] - s["st_value"], r["r_info_type"], r["r_addend"], st.get_symbol(r["r_info_sym"])))
    return sorted(out, key=lambda x: x[0])
def defined(e, sym):
    if sym["st_shndx"] != "SHN_UNDEF":
        sec = e.get_section(sym["st_shndx"])
        return sec, sec.data()[sym["st_value"]:sym["st_value"] + 16]
    for f in sorted(glob.glob(os.path.join(sys.argv[1], "driver*.o"))):
        o = ELFFile(open(f, "rb"))
        for t in o.get_section_by_name(".symtab").iter_symbols():
            if t.name == sym.name and t["st_shndx"] != "SHN_UNDEF":
                sec = o.get_section(t["st_shndx"])
                return sec, sec.data()[t["st_value"]:t["st_value"] + 16]
    raise KeyError(sym.name)
result = []
for pat, start, end in FUNCS:
    e, s = find(pat)
    code = e.get_section(s["st_shndx"]).data()[s["st_value"]:s["st_value"] + s["st_size"]]
    target = data[off(start):off(end)]
    rel = relocations(e, s)
    mask = set()
    for o, *_ in rel:
        mask.update(range(o, o + 4))
    n_ours = len(list(md.disasm(code, 0))); n_node = len(list(md.disasm(target, start)))
    diff = [i for i in range(min(len(code), len(target))) if code[i] != target[i] and i not in mask]
    same = len(code) == len(target) and not diff
    print(s.name, "size", len(code), "node", hex(start), len(target), "instructions", n_ours, n_node,
          "relocation fields", len(rel), "bytes differing outside them", len(diff) if len(code) == len(target) else "n/a (length differs)")
    rows = []
    if same:
        for o, kind, addend, sym in rel:
            disp = int.from_bytes(target[o:o + 4], "little", signed=True)
            name = sym.name or e.get_section(sym["st_shndx"]).name
            dest = start + o + disp - addend
            if kind == 9:
                slot = start + o + 4 + disp
                dest = slots[slot]
                how = "GOT slot %s -> %s" % (hex(slot), hex(dest))
            else:
                how = "rip-relative -> %s" % hex(dest)
            key = [k for k in EXPECT if k in name]
            if key:
                ok = EXPECT[key[0]][0] == dest; what = EXPECT[key[0]][1]
            else:
                sec, ours = defined(e, sym)
                n = 8 if "cst8" in sec.name else 12 if name.startswith("anon") else 16
                base = start + o + disp - addend if kind == 2 else dest
                theirs = data[off(base):off(base) + n]
                ok = ours[:n] == theirs
                what = "data %s bytes %s equal to node bytes at %s" % (name[:40], ours[:n].hex(), hex(base))
            print("  +%d kind %d %s %s %s" % (o, kind, name[:70], how, "ok" if ok else "MISMATCH"))
            if not (ok):
                raise AssertionError(name)
            rows.append({"offset": o, "width": 4, "kind": kind, "addend": addend, "symbol": name, "destination": dest, "note": what})
    result.append((pat, start, end, s.name, code, target, same, rows))
if "--write" in sys.argv:
    pat, start, end, name, code, target, same, rows = result[0]
    if not (same):
        raise AssertionError()
    open(os.path.join(HERE, "bodies.bin"), "wb").write(code)
    doc = {"schema_version": 1, "target_sha256": SHA, "rustc": "rustc 1.95.0",
           "build": "build.sh: median-rate probe (RE-001-node115-median-rate-bucket-run build.sh, thin LTO, 16 codegen units) with split.rs and up_push.rs",
           "records": [{"id": "node115-p06-vote-split-3673b80", "name": "median_reference_oracle_px vote split", "component": "foundation",
                        "start": start, "end": end, "symbol": re.sub(r"17h[0-9a-f]{16}E$", "", name), "source_offset": 0,
                        "source_body_sha256": hashlib.sha256(code).hexdigest(), "target_body_sha256": hashlib.sha256(target).hexdigest(),
                        "relocations": rows}]}
    open(os.path.join(HERE, "records.json"), "w").write(json.dumps(doc, indent=1) + chr(10))
    print("wrote bodies.bin and records.json", hashlib.sha256(code).hexdigest())
