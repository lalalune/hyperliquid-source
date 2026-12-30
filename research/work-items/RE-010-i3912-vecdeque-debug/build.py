"""Rebuild main.rs with rustc 1.95.0 and compare its two VecDeque Debug bodies with hl-node 115.

python3 research/work-items/RE-010-i3912-vecdeque-debug/build.py OUTDIR          build, compare, print
python3 research/work-items/RE-010-i3912-vecdeque-debug/build.py OUTDIR --write  also write records.json, bodies.bin
python3 research/work-items/RE-010-i3912-vecdeque-debug/build.py OUTDIR --check  fail unless stored files reproduce
"""
import glob, hashlib, json, os, struct, subprocess, sys
from pathlib import Path
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / "artifacts/node/115/hl-node"
NODE_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CMD = ["rustc", "+1.95.0", "--edition=2021", "--crate-name", "vd", "-C", "opt-level=3", "-C", "lto=thin",
       "-C", "codegen-units=16", "-C", "save-temps"]
PATTERN = "<alloc::collections::vec_deque::VecDeque<T,A> as core::fmt::Debug>::fmt"
TARGETS = [
    (0x582bcf0, 0x582bde9, "Oid", 0x5941a80),
    (0x24e9ec0, 0x24e9fb9, "Oid", 0x241ed40),
    (0x24e9fc0, 0x24ea0c9, "PriorityDequeEntry", 0x241e8d0),
    (0x582bdf0, 0x582bef9, "PriorityDequeEntry", 0x51acd10),
]
SIZES = {"Oid": 249, "PriorityDequeEntry": 265}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def node_image():
    data = NODE.read_bytes()
    assert sha(data) == NODE_SHA, "wrong target binary"
    elf = ELFFile(open(NODE, "rb"))
    segs = [(s["p_vaddr"], s["p_offset"], s["p_filesz"]) for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
    rel = {}
    for sec in elf.iter_sections():
        if sec.name == ".rela.dyn":
            for r in sec.iter_relocations():
                rel[r["r_offset"]] = r["r_addend"]
    def read(va, n):
        for v, o, fs in segs:
            if v <= va < v + fs:
                return data[o + va - v:o + va - v + n]
        raise KeyError(hex(va))
    return read, rel


def build(out):
    out = Path(out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    for p in glob.glob(str(out / "*.o")) + glob.glob(str(out / "*.bc")):
        os.remove(p)
    env = dict(os.environ, CARGO_INCREMENTAL="0")
    subprocess.run(CMD + [str(HERE / "main.rs"), "-o", str(out / "vd")], cwd=out, check=True, env=env)
    found = []
    for p in sorted(glob.glob(str(out / "*.rcgu.o"))):
        elf = ELFFile(open(p, "rb"))
        st = elf.get_section_by_name(".symtab")
        for sym in st.iter_symbols():
            if sym["st_info"]["type"] != "STT_FUNC" or sym["st_shndx"] == "SHN_UNDEF":
                continue
            name = subprocess.run(["c++filt", sym.name], capture_output=True, text=True).stdout.strip()
            if not name.startswith(PATTERN):
                continue
            sec = elf.get_section(sym["st_shndx"])
            body = sec.data()[sym["st_value"]:sym["st_value"] + sym["st_size"]]
            rows = []
            rel = elf.get_section_by_name(".rela" + sec.name)
            for r in (rel.iter_relocations() if rel else ()):
                off = r["r_offset"] - sym["st_value"]
                if 0 <= off < len(body):
                    t = st.get_symbol(r["r_info_sym"])
                    tn = subprocess.run(["c++filt", t.name], capture_output=True, text=True).stdout.strip()
                    rows.append({"offset": off, "width": 4, "kind": r["r_info_type"], "addend": r["r_addend"],
                                 "symbol": tn if not tn.startswith("anon.") else "anon (local constant)"})
            found.append({"symbol": name, "body": body, "relocations": rows})
    return found


def compare(found):
    read, dynrel = node_image()
    by_size = {}
    for f in found:
        by_size.setdefault(len(f["body"]), []).append(f)
    records, bodies, offsets = [], b"", {}
    for start, end, elem, elem_fmt in TARGETS:
        cands = by_size.get(end - start, [])
        assert len(cands) == 1 and SIZES[elem] == end - start, (hex(start), len(cands))
        f = cands[0]
        if f["symbol"] not in offsets:
            offsets[f["symbol"]] = len(bodies)
            bodies += f["body"]
        target = read(start, end - start)
        body = f["body"]
        mask = set()
        for r in f["relocations"]:
            mask.update(range(r["offset"], r["offset"] + r["width"]))
        diff = [i for i in range(len(body)) if body[i] != target[i]]
        refs = []
        for r in f["relocations"]:
            disp = struct.unpack("<i", target[r["offset"]:r["offset"] + 4])[0]
            va = start + r["offset"] + 4 + disp
            row = dict(r, node_target=hex(va))
            if r["kind"] == 9:
                row["node_got_value"] = hex(dynrel.get(va, 0))
            if "vtable" in r["symbol"] or r["symbol"].startswith("anon") and r["kind"] == 2:
                fmt_slot = dynrel.get(va + 0x18)
                if fmt_slot is not None:
                    row["node_vtable_fmt"] = hex(fmt_slot)
            refs.append(row)
        vt = [r for r in refs if "node_vtable_fmt" in r]
        records.append({
            "start": start, "end": end, "target_start": hex(start), "length": end - start,
            "element": elem, "symbol": f["symbol"], "source_offset": offsets[f["symbol"]],
            "source_body_sha256": sha(body), "target_body_sha256": sha(target),
            "raw_equal_bytes": len(body) - len(diff), "non_relocation_diff_bytes": len([i for i in diff if i not in mask]),
            "element_debug_fmt_expected": hex(elem_fmt),
            "element_debug_fmt_in_node_vtable": [r["node_vtable_fmt"] for r in vt],
            "relocations": [{k: r[k] for k in ("offset", "width", "kind", "addend")} for r in f["relocations"]],
            "relocation_targets": refs,
        })
    return records, bodies


def main():
    out = sys.argv[1]
    records, bodies = compare(build(out))
    doc = {"schema_version": 1, "packet": HERE.name, "target_sha256": NODE_SHA,
           "toolchain": "rustc 1.95.0", "command": " ".join(CMD) + " main.rs -o vd",
           "bodies_sha256": sha(bodies), "records": records}
    for r in records:
        ok = r["non_relocation_diff_bytes"] == 0 and r["element_debug_fmt_in_node_vtable"] == [r["element_debug_fmt_expected"]]
        print(r["target_start"], r["length"], r["element"], "raw_equal", r["raw_equal_bytes"],
              "non_reloc_diff", r["non_relocation_diff_bytes"], "elem_fmt", r["element_debug_fmt_in_node_vtable"],
              "OK" if ok else "FAIL")
    text = json.dumps(doc, indent=1) + "\n"
    if "--write" in sys.argv:
        (HERE / "records.json").write_text(text, encoding="utf-8")
        (HERE / "bodies.bin").write_bytes(bodies)
    if "--check" in sys.argv:
        assert (HERE / "bodies.bin").read_bytes() == bodies, "bodies.bin does not reproduce"
        assert (HERE / "records.json").read_text(encoding="utf-8") == text, "records.json does not reproduce"
        print("check: stored records.json and bodies.bin reproduce")


if __name__ == "__main__":
    main()
