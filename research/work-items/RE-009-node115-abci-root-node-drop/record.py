"""Static RE-009 comparison for the two #115 copies of the root node slot drop (0x41c70d0, 0x3d95590)."""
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
TOKEN = "drop_in_place$LT$core..option..Option$LT$probe..Node$GT$$GT$17h"
LOCAL, SHARED = 0x41C70D0, 0x3D95590
SIZE = 316
FLAGS = ["+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=true", "-Aunexpected_cfgs",
         "-Clto=thin", "-Ccodegen-units=16", "--emit=obj"]
EXTERNAL = {0x41D4490: "BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop",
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


def bind(target, start, native, fields, shared_name):
    decoded = operands(target.disassemble(start, native), start, start + len(native))
    windows = {w["id"]: w for w in byte_progress.load_registry(ROOT)["windows"]}
    links = []
    for r, ref in fields:
        off = r["offset"]
        if off in decoded:
            inst, va = decoded[off]
        else:
            va = start + off + 4 + struct.unpack_from("<i", native, off)[0]
            inst = None
            require(va == start, (hex(start), off))
        row = dict(offset=off, kind=r["kind"], source_symbol=ref, effective_va=hex(va))
        if inst is not None:
            row["instruction"] = hex(inst.address)
        if r["kind"] == 9:
            dest, token = GOT[va]
            require(target.relative[va] == dest and token in ref, row)
            row["destination"] = hex(dest)
        elif va in EXTERNAL:
            require(r["kind"] == 4 and EXTERNAL[va] in ref, row)
            if va == 0x41D4490:
                row["open_callee_body_bytes"] = len(target.body(va))
        elif va in (LOCAL, SHARED):
            require(r["kind"] == 4 and ref == shared_name and va == SHARED, row)
            row["destination"] = "shared copy" if start == LOCAL else "itself"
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
    variants = {
        "Sink without Drop impl": text.replace("impl Drop for Sink {", "impl Sink {"),
        "RE-002 stand-in payload ([u64; 200] + Vec<[u64; 4]>) without BufWriter":
            text.replace("pub type Payload = BufWriter<Sink>;\nconst _: () = assert!(std::mem::size_of::<Payload>() == 0x798);",
                         "pub struct Payload {\n    _words: [u64; 200],\n    _nodes: Vec<[u64; 4]>,\n}\nconst _: () = assert!(std::mem::size_of::<BufWriter<Sink>>() == 0x798);"),
    }
    target = Target()
    native = target.body(LOCAL)
    for label, src in variants.items():
        require(src != text, label)
        path = out / (label.split()[0].lower() + ".rs")
        path.write_text(src)
        bodies = rustc(path, out / ("ctl-" + label.split()[0].lower()))
        sizes = sorted(len(b) for _, b, _ in bodies)
        require(len(src) > 0, label)
        qual = any(len(b) == SIZE and compare(b, native, [f for f, _ in fl])["relocation_qualified"] for _, b, fl in bodies)
        rows.append(dict(control=label, out_of_line_instances=sizes, relocation_qualified=qual))
        print("control", label, sizes, "relocation_qualified", qual)
        require(not qual, label)
    return rows


def audit(out, write):
    target = Target()
    print("node #115", sha(target.data))
    found = rustc(SOURCE, out / "main")
    require(len(found) == 2, [n for n, _, _ in found])
    shared_name, = [n for n, _, _ in found if ".llvm." in n]
    local_name, = [n for n, _, _ in found if ".llvm." not in n]
    records, blob = [], b""
    for start, (name, body, fields) in ((LOCAL, next(f for f in found if f[0] == local_name)),
                                        (SHARED, next(f for f in found if f[0] == shared_name))):
        native = target.body(start)
        relocs = [r for r, _ in fields]
        comparison = compare(body, native, relocs)
        print(hex(start), name, len(body), sha(body), {k: v for k, v in comparison.items() if not isinstance(v, list)})
        require(len(body) == len(native) == SIZE and comparison["relocation_qualified"], "not relocation qualified")
        mutations(target, start, body, native, relocs)
        print("opcode mutation rejected, destination mutation detected")
        links = bind(target, start, native, fields, shared_name)
        sites = callers(target, start)
        print(len(links), "relocation destinations bound;", len(sites), "call sites in registered abci windows")
        records.append(dict(role="root_node_slot_drop_" + ("local" if start == LOCAL else "shared"), symbol=name,
                            start=start, end=start + len(native), target_body_sha256=sha(native),
                            source_offset=len(blob), source_length=len(body), source_body_sha256=sha(body),
                            relocations=relocs, links=links, comparison=comparison,
                            call_sites=[dict(window=w, site=s) for w, s in sites]))
        blob += body
    negatives = controls(out)
    result = dict(target_sha256=sha(target.data), records=records, controls=negatives)
    for name, data in (("bodies.bin", blob), ("compiled.json", (json.dumps(result, indent=2, sort_keys=True) + "\n").encode())):
        path = HERE / name
        if write:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
        print(name, sha(data))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    audit(args.out.resolve(), args.write)
