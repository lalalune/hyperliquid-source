#!/usr/bin/env python3
"""Write the registry shard for the windows in records.json and pin the evidence digests.

  python3 -B research/work-items/RE-001-node115-alloc-option-array-collect/register.py          check only
  python3 -B research/work-items/RE-001-node115-alloc-option-array-collect/register.py --write --build DIR  rewrite names.json, shard, digests

names.json maps each recorded symbol to its demangled name. The recorded symbols have the crate hash removed, which
breaks their v0 back-references, so --write demangles the unstripped symbol from the build directory given with --build.
"""
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

ITEM = "research/work-items/RE-001-node115-alloc-option-array-collect"
SHARD = "research/byte-windows/dep-rust-alloc-option-array-collect.json"
UNITS = {"u16": 16}


def clean(name):
    return re.sub(r"\[[0-9a-f]{1,16}\]", "", name).replace(": usize", "")


def describe(name):
    """Element type and array length from the demangled Vec<T>::from_iter name."""
    m = re.fullmatch(r"<alloc::vec::Vec<(.+?)> as alloc::vec::spec_from_iter::SpecFromIter<.+?, core::iter::adapters::GenericShunt<"
                     r"core::array::iter::IntoIter<core::option::Option<.+?>, (\d+)>, core::option::Option<core::convert::Infallible>>>>::from_iter", name)
    if not m:
        raise ValueError(name)
    return m[1], int(m[2])


def demangle(symbols):
    out = subprocess.run(["c++filt"], input="\n".join(symbols) + "\n", capture_output=True, text=True, check=True).stdout
    return dict(zip(symbols, [clean(x) for x in out.splitlines()]))


def windows(root=Path(".")):
    report = json.loads((root / ITEM / "records.json").read_text())
    blob = (root / ITEM / "bodies.bin").read_bytes()
    names = json.loads((root / ITEM / "names.json").read_text())
    out = []
    for i, r in enumerate(report["records"]):
        f = report["functions"][r["function"]]
        profile, symbol = f["symbol"].split(":", 1)
        element, length = describe(names[symbol])
        code = blob[f["source_offset"]:f["source_offset"] + f["length"]]
        if not (hashlib.sha256(code).hexdigest() == r["source_body_sha256"]):
            raise AssertionError()
        label = ("alloc (rustc 1.95.0 sysroot) Vec<%s>::from_iter over GenericShunt<array::IntoIter<Option<%s>, %d>, Option<Infallible>> "
                 "(Option<Vec<_>> collected from a %d-element array), stand-in 32-byte element %s, %d codegen units (0x%x)"
                 % (element, element, length, length, element, UNITS[profile], r["start"]))
        out.append({"id": "node115-alloc-option-array-collect-%x" % r["start"], "label": label,
                    "component": "assets", "dependency": "rust-alloc", "target": "node115",
                    "start": r["start"], "end": r["end"], "target_body_sha256": r["target_body_sha256"],
                    "source": {"path": ITEM + "/bodies.bin", "encoding": "binary", "offset": f["source_offset"],
                               "length": f["length"], "body_sha256": r["source_body_sha256"]},
                    "source_kind": "sysroot-crate rebuild",
                    "boundary_basis": "Complete .eh_frame FDE equals the Rust 1.95.0 ThinLTO Vec::from_iter of the option-array-collect probe (cargo, tikv-jemallocator 0.6.0) outside its relocation fields; exception tables are equal and every operand resolves consistently",
                    "evidence": ITEM + "/records.json",
                    "relocations": {"path": ITEM + "/records.json", "pointer": ["records", i, "relocations"]}})
    return out


def main():
    if "--write" in sys.argv:
        report = json.loads(Path(ITEM, "records.json").read_text())
        built = Path(sys.argv[sys.argv.index("--build") + 1]) / "release/deps"
        raw = set()
        for path in built.glob("optcollect-*.o"):
            out = subprocess.run(["nm", "--defined-only", str(path)], capture_output=True, text=True).stdout
            raw |= {line.split()[-1] for line in out.splitlines() if line.strip()}
        wanted = {f["symbol"].split(":", 1)[1] for f in report["functions"]}
        strip = re.compile(r"Cs[0-9A-Za-z]+_(?=10optcollect)")
        pick = {strip.sub("C", r): r for r in raw if strip.sub("C", r) in wanted}
        names = demangle([pick[w] for w in sorted(wanted)])
        Path(ITEM, "names.json").write_text(json.dumps({w: names[pick[w]] for w in sorted(wanted)}, indent=1, sort_keys=True) + "\n")
    shard = json.dumps({"schema_version": 1, "windows": windows()}, separators=(",", ":"), ensure_ascii=False) + "\n"
    digests = {ITEM + "/records.json": hashlib.sha256(Path(ITEM, "records.json").read_bytes()).hexdigest(),
               ITEM + "/bodies.bin": hashlib.sha256(Path(ITEM, "bodies.bin").read_bytes()).hexdigest()}
    if "--write" in sys.argv:
        Path(SHARD).write_text(shard)
        reg = json.loads(Path("research/byte-windows.json").read_text())
        if SHARD not in reg["shards"]:
            reg["shards"].append(SHARD)
        reg["evidence_sha256"].update(digests)
        Path("research/byte-windows.json").write_text(json.dumps(reg, separators=(",", ":"), ensure_ascii=False) + "\n")
    reg = json.loads(Path("research/byte-windows.json").read_text())
    live_shard = json.loads(Path(SHARD).read_text())
    exp_shard = json.loads(shard)
    if not (live_shard.get("schema_version") == exp_shard.get("schema_version")):
        raise AssertionError("shard schema mismatch")
    if not (len(live_shard["windows"]) == len(exp_shard["windows"])):
        raise AssertionError("shard window count mismatch")
    for lw, ew in zip(live_shard["windows"], exp_shard["windows"]):
        if not ((lw["start"], lw["end"], lw["target_body_sha256"]) == (ew["start"], ew["end"], ew["target_body_sha256"])):
            raise AssertionError("shard extent mismatch")
        cur = lw
        while cur.get("evidence") != ew["evidence"] and "prior_candidate" in cur:
            cur = cur["prior_candidate"]
        if not (cur == ew):
            raise AssertionError("shard is stale")
    if not (SHARD in reg["shards"] and all(reg["evidence_sha256"].get(k) == v for k, v in digests.items())):
        raise AssertionError()
    print("windows", len(json.loads(shard)["windows"]), "bytes", sum(w["end"] - w["start"] for w in json.loads(shard)["windows"]), "shard ok")


if __name__ == "__main__":
    main()
