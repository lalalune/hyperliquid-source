"""Static RE-009 comparison for the #115 vec::IntoIter drop 0x59d11c0 with 104-byte elements."""
import argparse
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-maintenance-identity"))
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import byte_progress
from dispatch import ROOT, LocalData, Target, compare, mutations, operands, require, sha

SOURCE = HERE / "probe.rs"
TOKEN = "IntoIter$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h"
START = 0x59D11C0
SIZE = 188
FLAGS = ["+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=true", "-Aunexpected_cfgs",
         "-Clto=thin", "-Ccodegen-units=16", "--emit=obj"]
EXTERNAL = {0x59508A0: "drop_in_place$LT$probe..Tree$GT$",
            0x63F0A50: "_Unwind_Resume"}
GOT = {0x64DF4A0: (0x635DE30, "sdallocx"), 0x64DF4C0: (0x1680CAB, "panic_in_cleanup")}
ROOT_GROUPS = "node115-fp-elf-root-group-"


def rustc(src, out):
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    subprocess.run(["rustc", *FLAGS, "--out-dir", out, src], cwd=ROOT, check=True)
    found = []
    for file in sorted(out.glob("*.rcgu.o")):
        obj = LocalData(file.read_bytes())
        strings = obj.read(obj.links(obj.symtab)[0])

        def name_at(offset):
            return strings[offset:strings.index(0, offset)].decode()

        for off, info, _, idx, value, size in obj.symbols:
            if info & 15 != 2 or TOKEN not in name_at(off):
                continue
            name = name_at(off)
            require(value == 0 and size == obj.secs[idx]["size"], name)
            fields = []
            for i, section in enumerate(obj.secs):
                if section["type"] != 4 or obj.links(i) != (obj.symtab, idx):
                    continue
                for pos, rinfo, add in struct.iter_unpack("<QQq", obj.read(i)):
                    o, _, _, index, _, _ = obj.symbols[rinfo >> 32]
                    ref = name_at(o) if o else obj.secs[index]["name"]
                    require(rinfo & 0xFFFFFFFF in (4, 9) and add == -4, (pos, ref))
                    fields.append((dict(offset=pos, width=4, kind=rinfo & 0xFFFFFFFF, addend=add), ref))
            found.append((name, obj.read(idx), sorted(fields, key=lambda f: f[0]["offset"])))
    return found


def bind(target, start, native, fields):
    decoded = operands(target.disassemble(start, native), start, start + len(native))
    require(set(decoded) == {r["offset"] for r, _ in fields}, "relocation offsets")
    links = []
    for r, ref in fields:
        inst, va = decoded[r["offset"]]
        row = dict(offset=r["offset"], kind=r["kind"], instruction=hex(inst.address), source_symbol=ref,
                   effective_va=hex(va))
        if r["kind"] == 9:
            dest, token = GOT[va]
            require(target.relative[va] == dest and token in ref, row)
            row["destination"] = hex(dest)
        elif va in EXTERNAL:
            require(r["kind"] == 4 and EXTERNAL[va] in ref, row)
            if va == 0x59508A0:
                row["open_callee_body_bytes"] = len(target.body(va))
        else:
            require(False, row)
        links.append(row)
    return links


def callers(target, start):
    out = []
    for w in byte_progress.load_registry(ROOT)["windows"]:
        if w.get("component") != "abci":
            continue
        body = target.read(w["start"], w["end"] - w["start"])
        for off, (inst, va) in operands(target.disassemble(w["start"], body), w["start"], w["end"]).items():
            if va == start:
                out.append((w["id"], hex(inst.address)))
    return sorted(out)


def controls(out):
    rows = []
    text = SOURCE.read_text()
    old = "pub struct Tree {\n    _a: String,\n    _b: String,\n    _c: String,\n    _kids: Vec<Tree>,\n    _n: u64,\n}\n"
    variants = {
        "element enum Branch(Vec<Tree>) | Map(BTreeMap<u64, Tree>) | Leaf([u64; 12])":
            "pub enum Tree {\n    Branch(Vec<Tree>),\n    Map(std::collections::BTreeMap<u64, Tree>),\n    Leaf([u64; 12]),\n}\n",
        "element enum Branch(Vec<Tree>) | Leaf([u64; 12])":
            "pub enum Tree {\n    Branch(Vec<Tree>),\n    Leaf([u64; 12]),\n}\n",
    }
    native = Target().body(START)
    for n, (label, repl) in enumerate(variants.items()):
        src = text.replace(old, repl)
        require(src != text, label)
        path = out / ("control%d.rs" % n)
        path.write_text(src)
        bodies = rustc(path, out / ("ctl%d" % n))
        sizes = sorted(len(b) for _, b, _ in bodies)
        qual = any(len(b) == SIZE and compare(b, native, [f for f, _ in fl])["relocation_qualified"] for _, b, fl in bodies)
        rows.append(dict(control=label, body_bytes=sizes, relocation_qualified=qual))
        print("control", label, sizes, "relocation_qualified", qual)
        require(not qual, label)
    return rows


def census(target, body, relocs):
    import elf_index
    _, ents = elf_index.unwind_index(target.data)
    hits = []
    for e in ents:
        s = e["start"]
        native = target.body(s)
        if len(native) == SIZE and compare(body, native, relocs)["relocation_qualified"]:
            hits.append(hex(s))
    return hits


def audit(out, write):
    target = Target()
    print("node #115", sha(target.data))
    (name, body, fields), = rustc(SOURCE, out / "main")
    native = target.body(START)
    relocs = [r for r, _ in fields]
    comparison = compare(body, native, relocs)
    print(hex(START), name, len(body), sha(body), {k: v for k, v in comparison.items() if not isinstance(v, list)})
    require(len(body) == len(native) == SIZE and comparison["relocation_qualified"], "not relocation qualified")
    mutations(target, START, body, native, relocs)
    print("opcode mutation rejected, destination mutation detected")
    links = bind(target, START, native, fields)
    sites = callers(target, START)
    print(len(links), "relocation destinations bound; call sites in registered abci windows:", sites)
    same = census(target, body, relocs)
    print("FDEs of 188 B relocation-qualified against the compiled body:", same)
    negatives = controls(out)
    result = dict(target_sha256=sha(target.data), records=[dict(
        role="tree_into_iter_drop", symbol=name, start=START, end=START + len(native),
        target_body_sha256=sha(native), source_offset=0, source_length=len(body), source_body_sha256=sha(body),
        relocations=relocs, links=links, comparison=comparison,
        call_sites=[dict(window=w, site=s) for w, s in sites], census=same)], controls=negatives)
    for fname, data in (("bodies.bin", body), ("compiled.json", (json.dumps(result, indent=2, sort_keys=True) + "\n").encode())):
        path = HERE / fname
        if write:
            path.write_bytes(data)
        require(path.read_bytes() == data, fname)
        print(fname, sha(data))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    audit(args.out.resolve(), args.write)
