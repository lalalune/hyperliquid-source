#!/usr/bin/env python3
"""Compare four #115 alloy writers (Header 0x22da880, 0x5adfd60, 0x22db3b0; Withdrawal 0x22a2650), 3 to 5 codegen units.

census.py --write OUT [OUT2]   compare OUT/all3..all5 (and OUT2, which must agree), write bodies.bin and census.json
census.py --control OUT        the same selection over OUT/all8 (8 codegen units, the parent packet's setting)
census.py --register           write the windows to research/byte-windows/dep-vendored-crates-p08.json
census.py                      verify census.json and bodies.bin against #115

Selection, relocation masks, the location proof and the comparison are those of
RE-002-node115-deps-wave-alloy-serde/census.py. Only the FDE set is limited to SELECT.
"""
import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
SELECT = (0x22a2650, 0x22da880, 0x22db3b0, 0x5adfd60)
SHARD = "research/byte-windows/dep-vendored-crates-p08.json"

spec = importlib.util.spec_from_file_location("alloy_census", HERE.parent / "RE-002-node115-deps-wave-alloy-serde/census.py")
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)
c.PREFIX = "node115-i11389-alloy-header-"
c.BUILDS = ("all3", "all4", "all5")
_require = c.require
c.require = lambda ok, message: _require(bool(ok), message)  # the parent passes a list to require()
_image = c.image


def image():
    data, text, locations, frames, shift = _image()
    return data, text, locations, {a: b for a, b in frames.items() if a in SELECT}, shift


c.image = image


def windows(doc):
    return [dict(
        id=r["id"], label=f"{r['crate']} {c.OWNERS[r['crate']]} {r['symbol']}", component="foundation",
        dependency="vendored-crates", target="node115", start=r["start"], end=r["end"],
        target_body_sha256=r["target_body_sha256"],
        source=dict(path=f"{REL}/bodies.bin", encoding="binary", offset=r["source_offset"],
                    length=r["end"] - r["start"], body_sha256=r["source_body_sha256"]),
        source_kind="rustc 1.95.0 ThinLTO build (3, 4 or 5 codegen units; see census.json build) of the vendored Alloy and serde crates",
        boundary_basis="Complete .eh_frame .text FDE and complete compiler function",
        evidence=f"{REL}/census.json",
        relocations=dict(path=f"{REL}/census.json", pointer=["records", i, "relocations"]))
        for i, r in enumerate(doc["records"])]


def main(argv):
    if argv[:1] == ["--control"]:
        c.BUILDS = ("all8",)
        blob, doc = c.select(argv[1], c.load_registry(ROOT))
        print("control all8:", json.dumps(doc["totals"]), "excluded", doc["excluded"])
        return
    if argv[:1] == ["--write"]:
        registry = c.load_registry(ROOT)
        results = [c.select(b, registry) for b in argv[1:]]
        c.require(all(r == results[0] for r in results), "builds differ")
        blob, doc = results[0]
        c.require(sorted(r["start"] for r in doc["records"]) == sorted(SELECT), "selected FDEs")
        (HERE / "bodies.bin").write_bytes(blob)
        (HERE / "census.json").write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")
        print(len(results), "identical builds;", "excluded", doc["excluded"])
    doc = json.loads((HERE / "census.json").read_bytes())
    print("verified", json.dumps(c.verify(doc, (HERE / "bodies.bin").read_bytes())))
    for r in doc["records"]:
        print(hex(r["start"]), r["end"] - r["start"], "raw_equal", r["raw_equal_bytes"],
              "masked fields", len(r["relocations"]), r["symbol"])
    if argv[:1] == ["--register"]:
        (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=windows(doc)), separators=(",", ":")) + "\n", encoding="utf-8")
        print("wrote", SHARD, len(doc["records"]), "windows")


if __name__ == "__main__":
    main(sys.argv[1:])
