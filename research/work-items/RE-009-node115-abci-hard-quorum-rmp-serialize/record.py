"""Static RE-009 comparison for the rmp_serde derive(Serialize) body of HardQuorum { q: f64, i: f64 }, two copies of 275 B.

0x58dcc10 and 0x2757cd0 are the same function in two codegen units (each calls its own copies of the rmp writers).
Each copy is called three times, right after the key hsc, from the abci vote-tracker serializers (name, hsc, i):
0x5371910, 0x5372990, 0x53730f0 and 0x28a8c20, 0x28a90f0, 0x28a9370. The body writes a two-entry map header (struct-map
flag at serializer +0xb) or a two-element array header, then the keys q and i (struct-map only) and the two f64 values.
The probe is the L1Map<Address, u64> serialize_field workspace plus HardQuorum in its own module and eight vote-tracker
structs (name: String, hsc: HardQuorum, i: L1Map<Address, u64>). With HardQuorum in the callers' module the body is
inlined into them. Nothing executes the node binary.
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
import byte_progress
import elf_index
from dispatch import ROOT, Target, compare, mutations, require, sha

_spec = importlib.util.spec_from_file_location(
    "writer_record", HERE.parent / "RE-009-node115-abci-state-writer-copies" / "record.py")
_writer = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_writer)
functions, resolve, call_sites = _writer.functions, _writer.resolve, _writer.call_sites

PROBE = HERE / "probe"
TOKEN = "SerializeStruct$GT$15serialize_field17h"
UNITS = tuple(("hard_quorum_rmp_%x" % a, a, "HardQuorum$GT$9serialize17h") for a in (0x2757CD0, 0x58DCC10))
COPIES = ["0x2757cd0", "0x58dcc10"]
CALLEES = dict([("13write_map_len17h", "rmp map header"), ("15write_array_len17h", "rmp array header"),
                ("3str9write_str17h", "rmp str writer"), ("write_f6417h", "rmp f64 writer")])
KEYS = (b"q", b"i")
ABSENT_OK = ("HardQuorum declared in the callers module (no separate module)",)
CONTROLS = dict([
    ("field i declared as f32",
     [("        i: f64,\n    }", "        i: f32,\n    }")]),
    ("HardQuorum declared in the callers module (no separate module)",
     [("pub mod hq {", "pub mod hq_unused {}\n" + chr(35) + "[derive(Serialize)]\npub struct HardQuorum {\n    q: f64,\n    i: f64,\n}\nmod hq_gone {"),
      ("use hq::HardQuorum;", "")]),
])


def build(out, probe=PROBE):
    target = out / "target"
    env = dict(os.environ, RUSTFLAGS="-Csave-temps")
    subprocess.run(["cargo", "+1.95.0", "fetch", "--locked", "--manifest-path", str(probe / "Cargo.toml")],
                   cwd=ROOT, env=env, check=True)
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--offline", "-j8", "--manifest-path",
                    str(probe / "Cargo.toml"), "--target-dir", str(target)], cwd=ROOT, env=env, check=True)
    return sorted((target / "release/deps").glob("app-*.rcgu.o"))


def bind(target, start, native, fields):
    rows = resolve(target, start, native, fields)
    for row in rows:
        dest = int(row["destination"], 16)
        role = [v for k, v in CALLEES.items() if k in row["source_symbol"]]
        if role:
            require(len(role) == 1 and len(target.body(dest)) > 0, row)
            row["callee"] = role[0]
            row["callee_body_bytes"] = len(target.body(dest))
            continue
        key = [k for k in KEYS if target.read(dest, len(k)) == k]
        require(len(key) == 1, row)
        row["rodata"] = key[0].decode()
    require(sorted(r["rodata"] for r in rows if "rodata" in r) == ["i", "q"], "keys")
    require(sorted(set(r["callee"] for r in rows if "callee" in r)) == sorted(CALLEES.values()), "callees")
    return rows


def census(target, body, relocs):
    _, ents = elf_index.unwind_index(target.data)
    return [hex(e["start"]) for e in ents if len(target.body(e["start"])) == len(body)
            and compare(body, target.body(e["start"]), relocs)["relocation_qualified"]]


def rmp_only(found):
    return [f for f in found if any("rmp" in ref for _, ref in f[2])]


def controls(out, native):
    rows = []
    for n, (label, pairs) in enumerate(CONTROLS.items()):
        probe = out / ("control%d" % n)
        shutil.copytree(PROBE, probe, ignore=shutil.ignore_patterns("target"), dirs_exist_ok=True)
        text = (PROBE / "app/src/main.rs").read_text()
        for o, r in pairs:
            require(o in text, label)
            text = text.replace(o, r)
        (probe / "app/src/main.rs").write_text(text)
        found = rmp_only(functions(build(probe, probe), UNITS[0][2]))
        sizes = [len(b) for _, b, _ in found]
        require(sizes or label in ABSENT_OK, "control built no rmp serializer: " + label)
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
        (name, body, fields), = rmp_only(functions(paths, token))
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
        windows = byte_progress.load_registry(ROOT)["windows"]
        inside = [[w["id"] for w in windows if w["start"] <= int(x, 16) < w["end"]] for x in sites]
        print("  call sites", list(zip(sites, inside)))
        cens[role] = census(target, body, relocs)
        print("  census", len(body), cens[role])
        require(COPIES is None or cens[role] == COPIES, "census %x" % start)
        comp = dict((w["id"], w.get("component")) for w in windows)
        require(any(comp[i] == "abci" for k in inside for i in k), "no abci caller %x" % start)
        records.append(dict(role=role, symbol=name, start=start, end=start + len(native),
                            target_body_sha256=sha(native), source_offset=len(blob), source_length=len(body),
                            source_body_sha256=sha(body), relocations=relocs, comparison=comparison, links=links,
                            call_sites=sites, caller_windows=inside))
        blob += body
    result = dict(target_sha256=sha(target.data), records=records, census=cens,
                  controls=controls(out, target.body(0x58DCC10)))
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
