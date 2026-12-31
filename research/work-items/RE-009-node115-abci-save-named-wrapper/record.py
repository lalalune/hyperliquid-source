"""Static RE-009 comparison for the #115 visor_abci_state save wrapper at 0x2c7d760 (489 bytes).

Probe: crate l1 holds a LazyLock<Env> (home String at +0x18, Once state at +0x50), an inline data_path(tag)
that picks extension rmp for tag == abci_state else json and formats HOME/hyperliquid_data/TAG.EXT, and
track_caller save_named<T>(name, value) = write_value(value, &data_path(name)).unwrap(). The writer callee is
the RE-009 state-writer copy 0x26a55a0. Nothing executes the node binary.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-maintenance-identity"))
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import elf_index
from dispatch import ROOT, Target, compare, mutations, require, sha
import importlib.util
_spec = importlib.util.spec_from_file_location(
    "writer_record", HERE.parent / "RE-009-node115-abci-state-writer-copies" / "record.py")
_writer = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_writer)
functions, resolve, call_sites, any_location = _writer.functions, _writer.resolve, _writer.call_sites, _writer.any_location

PROBE = HERE / "probe"
START = 0x2C7D760
TOKEN = "2l110save_named17h"


def build(out, probe=PROBE):
    target = out / "target"
    env = {**os.environ, "CARGO_PROFILE_RELEASE_CODEGEN_UNITS": "16", "RUSTFLAGS": "-Csave-temps"}
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "-j8", "--manifest-path",
                    str(probe / "Cargo.toml"), "--target-dir", str(target)], cwd=ROOT, env=env, check=True)
    return sorted((target / "release/deps").glob("app-*.rcgu.o"))


EXPECT = {
    "ENV": 0x64F06C0, "Once4call": 0x5C87D50, "Display$GT$3fmt": 0x24A7C50, "format_inner": 0x141E3A0,
    "StringNtNtCsgEmfK2I1SDS_4core3fmt7Display": 0x2B7BF20, "_rjem_sdallocx": 0x635DE30,
    "fu11write_value": 0x26A55A0, "unwrap_failed": 0x1680C30, "_Unwind_Resume": 0x63F0A50,
    "panic_in_cleanup": 0x1680CAB,
}
RODATA = {77: b"rmp", 84: b"json", 172: b"json", 220: b"\xc0\x01.\xc0\x00",
          278: b"\xc0\x12/hyperliquid_data/\xc0\x00", 387: b"called `Result::unwrap()` on an `Err` value"}
DATA_REL_RO = (123, 130, 394)

LET = ("    let ext = if *tag == \"abci_state\" { \"rmp\" } else { \"json\" };\n"
       "    let file = format!(\"{}.{}\", *tag, ext);\n")
INLINE = "    let file = format!(\"{}.{}\", *tag, if *tag == \"abci_state\" { \"rmp\" } else { \"json\" });\n"
CONTROLS = {
    "extension bound to a let before format": (INLINE, LET),
    "Env without repr(C) (home field reordered)": ("\x23[repr(C)]\n", ""),
}


def bind(target, native, fields):
    rows = resolve(target, START, native, fields)
    for row in rows:
        dest = int(row["destination"], 16)
        ref = row["source_symbol"]
        key = [k for k in EXPECT if k in ref]
        if key:
            require(len(key) == 1 and dest == EXPECT[key[0]], row)
        elif row["offset"] in RODATA:
            want = RODATA[row["offset"]]
            require(target.read(dest, len(want)) == want, row)
            row["rodata"] = want.decode("latin-1")
        else:
            require(row["offset"] in DATA_REL_RO and ".data.rel.ro" in ref, row)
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
        lib = probe / "l1/src/lib.rs"
        text = (PROBE / "l1/src/lib.rs").read_text()
        require(old in text, label)
        lib.write_text(text.replace(old, new))
        found = functions(build(probe, probe), TOKEN)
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
    found = functions(build(out / "main"), TOKEN)
    require(len(found) == 1, "one save_named")
    (name, body, fields), = found
    native = target.body(START)
    relocs = [r for r, _ in fields]
    require(len(native) == len(body), "size")
    comparison = compare(body, native, relocs)
    require(comparison["relocation_qualified"], "not qualified")
    mutations(target, START, body, native, relocs)
    print(hex(START), name, len(body), {k: v for k, v in comparison.items() if not isinstance(v, list)})
    links = bind(target, native, fields)
    for row in links:
        print("  link", row["offset"], row["source_symbol"][:72], row["destination"], row.get("rodata", ""))
    sites = [dict(site=hex(s), caller_location=any_location(target, s)) for s in call_sites(target, START)]
    print("call sites", sites)
    cens = census(target, body, relocs)
    print("census", len(body), cens)
    require(cens == [hex(START)], "census")
    rec = dict(role="save_named_wrapper", symbol=name, start=START, end=START + len(native),
               target_body_sha256=sha(native), source_offset=0, source_length=len(body),
               source_body_sha256=sha(body), relocations=relocs, comparison=comparison, links=links,
               call_sites=sites)
    result = dict(target_sha256=sha(target.data), records=[rec], census=cens, controls=controls(out, native))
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
