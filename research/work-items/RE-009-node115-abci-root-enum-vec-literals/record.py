"""Static RE-009 comparison for two Vec literal constructors called from abci root enum window 0x59d7fe0.

0x5aad470 (77 B) and 0x59dcd10 (85 B) allocate 0x30 / 0x60 bytes through jemalloc, store the niche word
0x8000000000000001 into each 24-byte element and return Vec { cap, ptr, len } with cap = len = 2 / 4. The probe is
vec![None, None] and vec![None, None, None, None] of Option<Option<String>> (stand-in element). Nothing executes
the node binary.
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
UNITS = (("vec_literal_2", 0x5AAD470, "3app3two17h"), ("vec_literal_4", 0x59DCD10, "3app4four17h"))
CALLER = (0x59D7FE0, "node115-fp-elf-root-enum-59d7fe0")
EXPECT = {"_rjem_malloc": 0x6355830, "handle_alloc_error": 0x141E264}
CONTROLS = {
    "vec![None; 2] (from_elem) instead of a literal": ("vec![None, None]\n", "vec![None; 2]\n"),
    "element Option<String> (niche word 0x8000000000000000)": (
        "pub fn two() -> Vec<Option<Option<String>>>", "pub fn two() -> Vec<Option<String>>"),
}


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
        found = functions(build(probe, probe), "3app3two17h")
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
        require(all(CALLER[0] <= int(s, 16) < CALLER[0] + len(target.body(CALLER[0])) for s in sites) and sites, sites)
        print("  call sites", sites, "inside", hex(CALLER[0]), CALLER[1])
        cens[role] = census(target, body, relocs)
        print("  census", len(body), len(cens[role]), "relocation-qualified FDEs; claimed only", hex(start))
        require(hex(start) in cens[role], "census %x" % start)
        records.append(dict(role=role, symbol=name, start=start, end=start + len(native),
                            target_body_sha256=sha(native), source_offset=len(blob), source_length=len(body),
                            source_body_sha256=sha(body), relocations=relocs, comparison=comparison, links=links,
                            call_sites=sites, caller_window=CALLER[1]))
        blob += body
    result = dict(target_sha256=sha(target.data), records=records, census=cens,
                  controls=controls(out, target.body(UNITS[0][1])))
    for fname, data in (("bodies.bin", blob), ("compiled.json", (json.dumps(result, indent=2) + "\n").encode())):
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
