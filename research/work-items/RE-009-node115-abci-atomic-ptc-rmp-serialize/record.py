"""Static RE-009 comparison for the rmp_serde derive(Serialize) body of a struct { mptc, ptc } of two AtomicU64, two copies of 276 B.

0x276ee60 and 0x5b065e0 are the same function in two codegen units (each calls its own rmp writer copies). Callers: abci
windows 0x2ce84f0 and 0x5673f30. The body writes a two-entry map header (struct-map flag at serializer +0xb) or a
two-element array header, then for each field the key (mptc, ptc; struct-map only) and the value through rmp write_uint.
Each value is loaded from the struct right before its write, after the key write: it is not hoisted above the calls.
With plain u64 fields rustc hoists the first load and the body is 274 B; AtomicU64 (serde serializes it by a relaxed
load) gives the node shape. The probe is the HardQuorum packet workspace plus pub mod pc with the struct and three caller
structs. Nothing executes the node binary.
"""
import argparse
import re
import struct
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
functions, resolve = _writer.functions, _writer.resolve


def call_sites(target, start):
    """Direct call (e8) and tail-jump (e9) sites with a rel32 to start."""
    text = [s for s in target.sections if s["name"] == ".text"][0]
    base = text["address"]
    data = target.read(base, text["size"])
    out = []
    for m in re.finditer(b"[\xe8\xe9]", data):
        i = m.start()
        if i + 5 <= len(data) and base + i + 5 + struct.unpack_from("<i", data, i + 1)[0] == start:
            out.append(base + i)
    return out

PROBE = HERE / "probe"
TOKEN = "SerializeStruct$GT$15serialize_field17h"
UNITS = tuple(("atomic_ptc_rmp_%x" % a, a, "Ptc$GT$9serialize17h") for a in (0x276EE60, 0x36CB410, 0x5B065E0))
COPIES = ["0x276ee60", "0x36cb410", "0x5b065e0"]
CALLEES = dict([("13write_map_len17h", "rmp map header"), ("15write_array_len17h", "rmp array header"),
                ("3str9write_str17h", "rmp str writer"), ("4uint10write_uint17h", "rmp uint writer")])
KEYS = (b"mptc", b"ptc")
ABSENT_OK = ()
CONTROLS = dict([
    ("plain u64 fields instead of AtomicU64",
     [("        mptc: std::sync::atomic::AtomicU64,\n        ptc: std::sync::atomic::AtomicU64,", "        mptc: u64,\n        ptc: u64,")]),
    ("ptc declared as AtomicU32",
     [("        ptc: std::sync::atomic::AtomicU64,", "        ptc: std::sync::atomic::AtomicU32,")]),
])


def abci_chain(target, start, windows, depth=3):
    """Walk direct callers (e8/e9) upward until each path reaches a registered window; return the paths."""
    _, ents = elf_index.unwind_index(target.data)
    starts = sorted(e["start"] for e in ents)

    def fde(a):
        import bisect
        return starts[bisect.bisect_right(starts, a) - 1]

    def owner(a):
        return [(w["id"], w.get("component")) for w in windows if w["start"] <= a < w["end"]]

    paths, frontier = [], [[start]]
    for _ in range(depth):
        nxt = []
        for path in frontier:
            for site in call_sites(target, path[-1]):
                hit = owner(site)
                if hit:
                    paths.append(dict(path=[hex(x) for x in path], site=hex(site), windows=hit))
                else:
                    nxt.append(path + [fde(site)])
        frontier = nxt
    require(paths and all(c == "abci" for p in paths for _, c in p["windows"]), "caller chain %x" % start)
    require(not frontier, "unresolved caller paths %x" % start)
    return paths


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
    require(sorted(r["rodata"] for r in rows if "rodata" in r) == ["mptc", "ptc"], "keys")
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
        owners = abci_chain(target, start, windows)
        print("  caller chain", [(p["path"], p["site"], [i for i, _ in p["windows"]]) for p in owners])
        records.append(dict(role=role, symbol=name, start=start, end=start + len(native),
                            target_body_sha256=sha(native), source_offset=len(blob), source_length=len(body),
                            source_body_sha256=sha(body), relocations=relocs, comparison=comparison, links=links,
                            call_sites=sites, caller_windows=inside, caller_chain=owners))
        blob += body
    result = dict(target_sha256=sha(target.data), records=records, census=cens,
                  controls=controls(out, target.body(0x5B065E0)))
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
