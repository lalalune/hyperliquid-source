"""Static RE-009 comparison for the abci history record helper 0x420b900 of node #115."""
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
from dispatch import ROOT, LocalData, Target, compare, extract, mutations, operands, require, sha

START = 0x420B900
CALLER = 0x3C12800
SOURCE = HERE / "probe/src/main.rs"
TOKEN = "6record17h"
DIRECT = {0x3926E50: ("5clone13clone_subtree", "node115-coll-w12-3926e50"),
          0x3CE1720: ("16History$LT$V$GT$6insert", None),
          0x392EA10: ("BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop", "node115-rsc-392ea10"),
          0x3CEB040: ("16History$LT$V$GT$9pop_first", None)}
GOT = {0x64DF830: (0x1680C10, "6option13unwrap_failed")}
LOCATION = 0x646F278
FLAGS = ["--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes", "--crate-type=bin", "--crate-name", "probe",
         "-Csave-temps"]


def rustc(src, out, cgu):
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    subprocess.run(["rustc", "+1.95.0", *FLAGS, f"-Ccodegen-units={cgu}", "--out-dir", out, src], cwd=ROOT, check=True)
    return extract(out, token=TOKEN, pattern="probe.probe.*.rcgu.o")


def local_bytes(folder, ref, n):
    hits = []
    for file in sorted(folder.glob("probe.probe.*.rcgu.o")):
        obj = LocalData(file.read_bytes())
        if ref in obj.named:
            idx, v, size = obj.named[ref]
            hits.append(obj.read(idx)[v:v + n])
    require(len(hits) == 1, ref)
    return hits[0]


def bind(target, native, fields, folder):
    decoded = operands(target.disassemble(START, native), START, START + len(native))
    require(set(decoded) == {r["offset"] for r, _ in fields} and len(fields) == 7, "relocation offsets")
    windows = {w["id"]: w for w in byte_progress.load_registry(ROOT)["windows"]}
    links = []
    for r, ref in fields:
        inst, va = decoded[r["offset"]]
        row = dict(offset=r["offset"], kind=r["kind"], instruction=hex(inst.address), source_symbol=ref,
                   effective_va=hex(va))
        if r["kind"] == 9:
            dest, token = GOT[va]
            require(target.relative[va] == dest and token in ref, row)
            row["destination"] = hex(dest)
        elif va in DIRECT:
            token, wid = DIRECT[va]
            require(r["kind"] == 4 and token in ref, row)
            if wid:
                w = windows[wid]
                require(w["start"] == va and w["target_body_sha256"] == sha(target.body(va)), row)
                row["window"] = wid
            else:
                row["open_callee_body_bytes"] = len(target.body(va))
        elif va == LOCATION:
            native_loc = target.read(va, 24)
            require(r["kind"] == 2 and "anon" in ref and local_bytes(folder, ref, 24)[8:] == native_loc[8:], row)
            length, line, col = struct.unpack("<QII", native_loc[8:])
            path = target.read(target.relative[va], length).decode()
            require(path.endswith("alloc/src/collections/btree/map.rs"), path)
            row["location"] = dict(file=path, line=line, column=col)
        else:
            require(False, row)
        links.append(row)
    return links


def controls(out):
    rows = []
    _, _, body, _ = rustc(SOURCE, out / "cgu1", 1)
    rows.append(dict(control="codegen-units=1", body_bytes=len(body)))
    print("control codegen-units=1:", len(body), "bytes (inlined callees, rejected)")
    text = SOURCE.read_text()
    cut = text.index("pub struct Tracker")
    variant = out / "no_inline_never.rs"
    variant.write_text(text[:cut].replace("    \x23[inline(never)]\n", "") + text[cut:])
    _, _, body, _ = rustc(variant, out / "free", 16)
    rows.append(dict(control="History::insert/pop_first without inline(never)", body_bytes=len(body)))
    print("control callees inlinable:", len(body), "bytes (rejected)")
    require(all(r["body_bytes"] != 190 for r in rows), rows)
    return rows


def audit(out, write):
    target = Target()
    print("node #115", sha(target.data))
    _, symbol, body, fields = rustc(SOURCE, out / "main", 16)
    native = target.body(START)
    relocs = [r for r, _ in fields]
    comparison = compare(body, native, relocs)
    print(symbol, len(body), sha(body), {k: v for k, v in comparison.items() if not isinstance(v, list)})
    require(len(body) == len(native) == 190 and comparison["relocation_qualified"], "not relocation qualified")
    mutations(target, START, body, native, relocs)
    print("opcode mutation rejected, destination mutation detected")
    caller = target.body(CALLER)
    calls = operands(target.disassemble(CALLER, caller), CALLER, CALLER + len(caller))
    sites = sorted(hex(i.address) for i, d in calls.values() if d == START)
    require(len(sites) == 1, sites)
    links = bind(target, native, fields, out / "main")
    print("7 relocation destinations bound; called from", sites)
    negatives = controls(out)
    result = dict(target_sha256=sha(target.data), records=[dict(
        role="history_record", symbol=symbol, start=START, end=START + len(native),
        target_body_sha256=sha(native), source_offset=0, source_length=len(body), source_body_sha256=sha(body),
        relocations=relocs, links=links, comparison=comparison, call_sites=sites, controls=negatives)])
    for name, data in (("bodies.bin", body), ("compiled.json", (json.dumps(result, indent=2) + "\n").encode())):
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
