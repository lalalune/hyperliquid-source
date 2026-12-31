"""Static RE-009 comparison for the element slice drop 0x5b4e510 (116 B) called from abci windows 0x49dfdd0 and 0x4a760c0.

The body walks Vec elements of 0x68 bytes and calls the drop glue of the field at +8 (foundation window 0x5b0d830,
a pair of capacity-niche L1 values: VecDeque or BTreeMap), with the panic-safe continuation loop. The probe is
drop_in_place of the slice of a repr(C) stand-in element. Nothing executes the node binary.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-maintenance-identity"))
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import elf_index
from dispatch import ROOT, Target, compare, mutations, require, sha

_spec = importlib.util.spec_from_file_location(
    "writer_record", HERE.parent / "RE-009-node115-abci-state-writer-copies" / "record.py")
_writer = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_writer)
functions, resolve, call_sites = _writer.functions, _writer.resolve, _writer.call_sites

PROBE = HERE / "probe"
UNITS = (("elem_slice_drop", 0x5B4E510, "3app10drop_slice17h"),)
CALLERS = ((0x49DFDD0, "node115-alt-decode3-49dfdd0"), (0x4A760C0, "node115-alt-decode3-4a760c0"))
EXPECT = dict([("drop_in_place$LT$$LP$core..result", 0x5B0D830), ("_Unwind_Resume", 0x63F0A50),
               ("panic_in_cleanup", 0x1680CAB)])
CONTROLS = dict([
    ("element without the trailing 32-byte Copy field (stride 0x48)", ("    pub c: [u64; 4],\n", "")),
    ("slice starting at element 1", ("drop_in_place(&mut v[..])", "drop_in_place(&mut v[1..])")),
])


def build(out, probe=PROBE):
    target = out / "target"
    env = {**os.environ, "RUSTFLAGS": "-Csave-temps"}
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "-j8", "--manifest-path",
                    str(probe / "Cargo.toml"), "--target-dir", str(target)], cwd=ROOT, env=env, check=True)
    return sorted((target / "release/deps").glob("app-*.rcgu.o"))


def bind(target, start, native, fields):
    rows = resolve(target, start, native, fields)
    for row in rows:
        key = [k for k in EXPECT if k in row["source_symbol"]]
        require(len(key) == 1 and int(row["destination"], 16) == EXPECT[key[0]], row)
    return rows


def census(target, body, relocs):
    _, ents = elf_index.unwind_index(target.data)
    return [hex(e["start"]) for e in ents if len(target.body(e["start"])) == len(body)
            and compare(body, target.body(e["start"]), relocs)["relocation_qualified"]]


def controls(out, native):
    rows = []
    for n, (label, (old, new)) in enumerate(CONTROLS.items()):
        probe = out / ("control%d" % n)
        shutil.copytree(PROBE, probe, ignore=shutil.ignore_patterns("target"), dirs_exist_ok=True)
        text = (PROBE / "src/main.rs").read_text()
        require(text.count(old) == 1, label)
        (probe / "src/main.rs").write_text(text.replace(old, new))
        found = functions(build(probe, probe), UNITS[0][2])
        sizes = [len(b) for _, b, _ in found]
        qual = any(len(b) == len(native) and compare(b, native, [r for r, _ in f])["relocation_qualified"]
                   for _, b, f in found)
        print("control", label, sizes, "relocation_qualified", qual)
        require(not qual, label)
        rows.append(dict(control=label, body_bytes=sizes, relocation_qualified=qual))
    return rows


def audit(out, write):
    target = Target()
    print("node #115", sha(target.data))
    paths = build(out / "main")
    records, blob, cens = [], b"", {}
    for role, start, token in UNITS:
        (name, body, fields), = functions(paths, token)
        native = target.body(start)
        relocs = [r for r, _ in fields]
        require(len(native) == len(body), "size %x" % start)
        comparison = compare(body, native, relocs)
        require(comparison["relocation_qualified"], "not qualified %x" % start)
        mutations(target, start, body, native, relocs)
        print(hex(start), role, name, len(body), {k: v for k, v in comparison.items() if not isinstance(v, list)})
        links = bind(target, start, native, fields)
        for row in links:
            print("  link", row["offset"], row["source_symbol"], row["destination"])
        sites = [hex(s) for s in call_sites(target, start)]
        inside = [[c[1] for c in CALLERS if c[0] <= int(x, 16) < c[0] + len(target.body(c[0]))] for x in sites]
        require(sites and all(len(k) == 1 for k in inside), sites)
        print("  call sites", sites, "inside", [k[0] for k in inside])
        cens[role] = census(target, body, relocs)
        print("  census", len(body), len(cens[role]), "relocation-qualified FDEs; claimed only", hex(start))
        require(hex(start) in cens[role], "census %x" % start)
        records.append(dict(role=role, symbol=name, start=start, end=start + len(native),
                            target_body_sha256=sha(native), source_offset=len(blob), source_length=len(body),
                            source_body_sha256=sha(body), relocations=relocs, comparison=comparison, links=links,
                            call_sites=sites, caller_windows=[k[0] for k in inside]))
        blob += body
    result = dict(target_sha256=sha(target.data), records=records, census=cens,
                  controls=controls(out, target.body(UNITS[0][1])))
    for fname, data in (("bodies.bin", blob), ("compiled.json", (json.dumps(result, indent=2, sort_keys=True) + "\n").encode())):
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
