#!/usr/bin/env python3
"""Write the registry shard for the windows in records.json and pin the evidence digests.

  python3 -B research/work-items/RE-001-node115-alloc-vec-clone/register.py          check only
  python3 -B research/work-items/RE-001-node115-alloc-vec-clone/register.py --write  rewrite names.json, shard and digests

--write demangles the recorded symbols with GNU c++filt (Rust v0) into names.json; the check reads names.json.
"""
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools"))
from packet_files import unchanged  # noqa: E402

ITEM = "research/work-items/RE-001-node115-alloc-vec-clone"
SHARD = "research/byte-windows/dep-rust-alloc-vec-clone.json"
UNITS = {"u2": 2, "u16": 16}


def clean(name):
    return re.sub(r"\[[0-9a-f]{1,16}\]", "", name).replace(": usize>", ">")


def describe(name):
    """Stand-in element, its size and alignment from a demangled Vec::clone name."""
    m = re.fullmatch(r"<alloc::vec::Vec<vecclone::([AT])<(\d+)>> as core::clone::Clone>::clone", name)
    if not m:
        raise ValueError(name)
    return "%s<%s>" % (m[1], m[2]), 8 * int(m[2]), 16 if m[1] == "A" else 8


def demangle(symbols):
    out = subprocess.run(["c++filt"], input="\n".join(symbols) + "\n", capture_output=True, text=True, check=True).stdout
    return dict(zip(symbols, [clean(x) for x in out.splitlines()]))


def windows(root=Path(".")):
    report = json.loads((root / ITEM / "records.json").read_text(encoding="utf-8"))
    blob = (root / ITEM / "bodies.bin").read_bytes()
    names = json.loads((root / ITEM / "names.json").read_text(encoding="utf-8"))
    out = []
    for i, r in enumerate(report["records"]):
        f = report["functions"][r["function"]]
        profile, symbol = f["symbol"].split(":", 1)
        element, size, align = describe(names[symbol])
        code = blob[f["source_offset"]:f["source_offset"] + f["length"]]
        assert hashlib.sha256(code).hexdigest() == r["source_body_sha256"]
        label = ("alloc (rustc 1.95.0 sysroot) <Vec<T> as Clone>::clone for %d-byte elements aligned to %d whose clone and drop "
                 "are out-of-line calls, stand-in element %s, %d codegen units (0x%x)" % (size, align, element, UNITS[profile], r["start"]))
        out.append({"id": "node115-alloc-vec-clone-%x" % r["start"], "label": label,
                    "component": "foundation", "dependency": "rust-alloc", "target": "node115",
                    "start": r["start"], "end": r["end"], "target_body_sha256": r["target_body_sha256"],
                    "source": {"path": ITEM + "/bodies.bin", "encoding": "binary", "offset": f["source_offset"],
                               "length": f["length"], "body_sha256": r["source_body_sha256"]},
                    "source_kind": "sysroot-crate rebuild",
                    "boundary_basis": "Complete .eh_frame FDE equals the Rust 1.95.0 ThinLTO Vec::clone of the vec-clone probe (cargo, tikv-jemallocator 0.6.0) outside its relocation fields; exception tables are equal and every operand resolves consistently",
                    "evidence": ITEM + "/records.json",
                    "relocations": {"path": ITEM + "/records.json", "pointer": ["records", i, "relocations"]}})
    return out


def main():
    if "--write" in sys.argv:
        report = json.loads(Path(ITEM, "records.json").read_text(encoding="utf-8"))
        symbols = sorted({f["symbol"].split(":", 1)[1] for f in report["functions"]})
        Path(ITEM, "names.json").write_text(json.dumps(demangle(symbols), indent=1, sort_keys=True) + "\n", encoding="utf-8")
    shard = json.dumps({"schema_version": 1, "windows": windows()}, separators=(",", ":"), ensure_ascii=False) + "\n"
    digests = {ITEM + "/records.json": hashlib.sha256(Path(ITEM, "records.json").read_bytes()).hexdigest(),
               ITEM + "/bodies.bin": hashlib.sha256(Path(ITEM, "bodies.bin").read_bytes()).hexdigest()}
    if "--write" in sys.argv:
        Path(SHARD).write_text(shard, encoding="utf-8")
        reg = json.loads(Path("research/byte-windows.json").read_text(encoding="utf-8"))
        if SHARD not in reg["shards"]:
            reg["shards"].append(SHARD)
        reg["evidence_sha256"].update(digests)
        Path("research/byte-windows.json").write_text(json.dumps(reg, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")
    reg = json.loads(Path("research/byte-windows.json").read_text(encoding="utf-8"))
    assert unchanged(SHARD, shard.encode()), "shard is stale"
    assert SHARD in reg["shards"] and all(reg["evidence_sha256"].get(k) == v for k, v in digests.items())
    print("windows", len(json.loads(shard)["windows"]), "bytes", sum(w["end"] - w["start"] for w in json.loads(shard)["windows"]), "shard ok")


if __name__ == "__main__":
    main()
