"""Static RE-009 comparison for the abci history record helper 0x420b9c0 (Entry instance) of node #115."""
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

START = 0x420B9C0
SIZE = 476
CALLER = 0x3C12800
SOURCE = HERE / "probe/src/main.rs"
TOKEN = "6record17h"
DIRECT = {0x3920A30: ("5clone13clone_subtree", "node115-w4-thinlto-rust-alloc-3920a30"),
          0x457F2F0: ("VecDeque$LT$T$C$A$GT$$u20$as$u20$core..clone..Clone$GT$5clone", "node115-rsc-457f2f0"),
          0x391C6A0: ("5clone13clone_subtree", "node115-coll-w12-391c6a0"),
          0x3CDBA10: ("MapOrDeque$LT$K$C$V$GT$6insert", None),
          0x4233CD0: ("drop_in_place$LT$probe..entry..Entry$GT$", None),
          0x3CEB5A0: ("MapOrDeque$LT$K$C$V$GT$9pop_first", None),
          0x4231680: ("drop_in_place$LT$probe..entry..AddrSet$GT$", "node115-w20-unattributed-b-4231680")}
PLT = {0x63F0A50: "_Unwind_Resume"}
GOT = {0x64DF830: (0x1680C10, "6option13unwrap_failed"), 0x64DF4C0: (0x1680CAB, "16panic_in_cleanup")}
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
        hits += [obj.read(i)[:n] for i, sec in enumerate(obj.secs) if sec["name"] == ref]
    require(len(hits) == 1, ref)
    return hits[0]


def bind(target, native, fields, folder):
    decoded = operands(target.disassemble(START, native), START, START + len(native))
    require(set(decoded) == {r["offset"] for r, _ in fields} and len(fields) == 14, "relocation offsets")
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
        elif va in PLT:
            stub = target.read(va, 6)
            require(r["kind"] == 4 and ref == PLT[va] and stub[:2] == b"\xff\x25", row)
            slot = va + 6 + struct.unpack("<i", stub[2:])[0]
            row["plt_stub"] = dict(symbol=PLT[va], got_slot=hex(slot))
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


VARIANTS = (
    ("AddrSet with derived Clone",
     "    pub struct AddrSet {",
     "    \x23[derive(Clone)]\n    pub struct AddrSet {",
     ("    impl Clone for AddrSet {\n        fn clone(&self) -> Self {\n            AddrSet { inner: self.inner.clone() }\n"
      "        }\n    }\n", "")),
    ("HeightMap newtype removed (plain BTreeMap<u64, u64> field)",
     "pub map: HeightMap,", "pub map: std::collections::BTreeMap<u64, u64>,",
     ("entry::HeightMap { inner: BTreeMap::new() }", "BTreeMap::new()")),
)


def controls(out, native):
    rows = []
    _, _, body, fields = rustc(SOURCE, out / "cgu16", 16)
    rows.append(dict(control="codegen-units=16", body_bytes=len(body)))
    print("control codegen-units=16:", len(body), "bytes")
    text = SOURCE.read_text()
    for i, (label, old, new, extra) in enumerate(VARIANTS):
        require(old in text and extra[0] in text, label)
        variant = out / f"variant{i}.rs"
        variant.write_text(text.replace(extra[0], extra[1]).replace(old, new))
        _, _, body, fields = rustc(variant, out / f"variant{i}", 1)
        same = len(body) == len(native) and compare(body, native, [f for f, _ in fields])["relocation_qualified"]
        rows.append(dict(control=label, body_bytes=len(body), relocation_qualified=bool(same)))
        print("control", label + ":", len(body), "bytes, relocation_qualified", bool(same))
    require(not any(r.get("relocation_qualified") for r in rows[1:]), rows)
    return rows


def audit(out, write):
    target = Target()
    print("node #115", sha(target.data))
    _, symbol, body, fields = rustc(SOURCE, out / "main", 1)
    native = target.body(START)
    relocs = [r for r, _ in fields]
    comparison = compare(body, native, relocs)
    print(symbol, len(body), sha(body), {k: v for k, v in comparison.items() if not isinstance(v, list)})
    require(len(body) == len(native) == SIZE and comparison["relocation_qualified"], "not relocation qualified")
    mutations(target, START, body, native, relocs)
    print("opcode mutation rejected, destination mutation detected")
    caller = target.body(CALLER)
    calls = operands(target.disassemble(CALLER, caller), CALLER, CALLER + len(caller))
    sites = sorted(hex(i.address) for i, d in calls.values() if d == START)
    require(len(sites) == 1, sites)
    links = bind(target, native, fields, out / "main")
    print("14 relocation destinations bound; called from", sites)
    for row in links:
        print(" ", row["offset"], row["kind"], row["effective_va"], row.get("window") or row.get("destination") or row.get("plt_stub")
              or row.get("location") or ("open callee, %d B" % row["open_callee_body_bytes"]))
    negatives = controls(out, native)
    result = dict(target_sha256=sha(target.data), records=[dict(
        role="history_record_entry", symbol=symbol, start=START, end=START + len(native),
        target_body_sha256=sha(native), source_offset=0, source_length=len(body), source_body_sha256=sha(body),
        relocations=relocs, links=links, comparison=comparison, call_sites=sites, controls=negatives)])
    for name, data in (("bodies.bin", body), ("compiled.json", (json.dumps(result, indent=2, sort_keys=True) + "\n").encode())):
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
