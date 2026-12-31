"""Static RE-009 comparison: L1Map<u64, V>::pop_first for both abci history trackers of node #115."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-maintenance-identity"))
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import byte_progress
from dispatch import ROOT, Target, imports, mutations, operands, require, sha
import dispatch

PROBE = HERE / "probe/src"
FLAGS = ["--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes", "--crate-type=bin", "--crate-name", "probe",
         "-Csave-temps"]
PANIC = 0x1680CAB
# start -> (body length, caller, {direct callee: (symbol part, registered window or None)})
BODIES = {
    0x3CEB040: (686, 0x420B900, {
        0x37121E0: ("OccupiedEntry$LT$K$C$V$C$A$GT$9remove_kv", "node115-w4-thinlto-rust-alloc-37121e0"),
        0x3DC3660: ("SpecFromIter", "node115-rust-vendor-w5-rust-alloc-3dc3660"),
        0x3935E80: ("BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop",
                    "node115-w5-thinlto-rust-alloc-3935e80"),
        0x392EA10: ("BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop", "node115-rsc-392ea10")}),
    0x3CEB5A0: (724, 0x420B9C0, {
        0x3712950: ("OccupiedEntry$LT$K$C$V$C$A$GT$9remove_kv", "node115-rsc-3712950"),
        0x3DB01E0: ("SpecFromIter", None),
        0x3932C30: ("BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop", None),
        0x3D10DD0: ("drop_in_place", None)}),
    # Second copy of the same body, reached from the second copy of the record helper.
    0x2DD0070: (724, 0x2754C70, {
        0x26E0D30: ("OccupiedEntry$LT$K$C$V$C$A$GT$9remove_kv", "node115-rsc-26e0d30"),
        0x2373100: ("SpecFromIter", None),
        0x247C020: ("BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop", None),
        0x2DFF370: ("drop_in_place", None)}),
}


def build(src, out, cgu=16):
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    subprocess.run(["rustc", "+1.95.0", *FLAGS, f"-Ccodegen-units={cgu}", "--out-dir", out, src / "main.rs"],
                   cwd=ROOT, check=True, capture_output=True)
    found = {}
    for obj in sorted(out.glob("probe.probe.*.rcgu.o")):
        listing = subprocess.run(["nm", "-S", obj], capture_output=True, text=True, check=True).stdout
        for line in listing.splitlines():
            part = line.split()
            if len(part) == 4 and "9pop_first17h" in part[3] and "L1Map$LT$" in part[3]:
                _, name, body, fields = dispatch.extract(out, token=part[3], pattern=obj.name)
                found[name] = (body, fields)
    return found


def qualified(found, native):
    hits = []
    for name, (body, fields) in found.items():
        if len(body) == len(native):
            result = byte_progress.compare(body, native, [r for r, _ in fields])
            if result["relocation_qualified"]:
                hits.append((name, body, fields, result))
    return hits


def bind(target, start, native, fields, windows):
    decoded = operands(target.disassemble(start, native), start, start + len(native))
    require(set(decoded) == {r["offset"] for r, _ in fields}, "relocation offsets")
    plt, callees, links = imports(target), BODIES[start][2], []
    for r, ref in fields:
        inst, va = decoded[r["offset"]]
        row = dict(offset=r["offset"], kind=r["kind"], instruction=hex(inst.address), source_symbol=ref,
                   effective_va=hex(va))
        if r["kind"] == 9:
            require(target.relative[va] == PANIC and "panic_in_cleanup" in ref, row)
            row["destination"] = hex(PANIC)
        elif va in callees:
            token, wid = callees[va]
            require(r["kind"] == 4 and token in ref, row)
            if wid:
                w = windows[wid]
                require(w["start"] == va and w["target_body_sha256"] == sha(target.body(va)[:w["end"] - va]), row)
                row["window"] = wid
            else:
                row["open_callee"] = True
        else:
            require(ref == "_Unwind_Resume" and plt[va] == ref, row)
        links.append(row)
    return links


def variant(out, name, edit, cgu=16):
    src = out / f"src-{name}"
    shutil.rmtree(src, ignore_errors=True)
    shutil.copytree(PROBE, src)
    edit(src)
    return build(src, out / name, cgu)


def swap(file, old, new):
    def edit(src):
        text = (src / file).read_text()
        require(text.count(old) == 1, old)
        (src / file).write_text(text.replace(old, new))
    return edit


def same_module(src):
    main, lib = (src / "main.rs").read_text(), (src / "l1_map.rs").read_text()
    lib = lib.replace("use std::collections::{BTreeMap, VecDeque, btree_map};", "use std::collections::btree_map;")
    (src / "main.rs").write_text(main.replace("mod l1_map;\nuse l1_map::L1Map;\n", "") + lib)


def audit(out, write):
    target = Target()
    print("node #115", sha(target.data))
    windows = {w["id"]: w for w in byte_progress.load_registry(ROOT)["windows"]}
    found = build(PROBE, out / "main")
    tests = {
        "no demotion after the pop": variant(out, "nodemote", swap("l1_map.rs", "        self.demote();\n        r\n", "        r\n")),
        "demote below 33 rows": variant(out, "limit33", swap("l1_map.rs", "t.len() < 32", "t.len() < 33")),
        "L1Map in the caller's module": variant(out, "onemodule", same_module),
        "codegen-units=1": variant(out, "cgu1", lambda src: None, 1),
    }
    blob, records = b"", []
    for start, (length, caller, _) in BODIES.items():
        native = target.body(start)
        require(len(native) == length, (hex(start), len(native)))
        (name, body, fields, result), = qualified(found, native)
        relocs = [r for r, _ in fields]
        mutations(target, start, body, native, relocs)
        links = bind(target, start, native, fields, windows)
        code = target.body(caller)
        sites = sorted(hex(i.address) for i, d in operands(
            target.disassemble(caller, code), caller, caller + len(code)).values() if d == start)
        require(len(sites) == 1, sites)
        negatives = []
        for label, other in tests.items():
            require(len(other) == 2 and not qualified(other, native), label)
            negatives.append(dict(control=label, body_bytes=sorted(len(b) for b, _ in other.values())))
        print(hex(start), length, "bytes;", result["equal_non_relocation_bytes"], "equal non-relocation bytes;",
              len(links), "fields bound;", sum("open_callee" in r for r in links), "to open callees; called from", sites)
        if body not in blob:
            blob += body
        records.append(dict(symbol=name, start=start, end=start + length, target_body_sha256=sha(native),
                            source_offset=blob.index(body), source_length=length, source_body_sha256=sha(body),
                            relocations=relocs, links=links, comparison=result, call_sites=sites, controls=negatives))
    for row in records[0]["controls"]:
        print("rejected:", row["control"], row["body_bytes"])
    result = dict(target_sha256=sha(target.data), records=records)
    for name, data in (("bodies.bin", blob), ("compiled.json", (json.dumps(result, indent=1, sort_keys=True) + "\n").encode())):
        if write:
            (HERE / name).write_bytes(data)
        require((HERE / name).read_bytes() == data, name)
        print(name, sha(data))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    audit(args.out.resolve(), args.write)
