#!/usr/bin/env python3
"""Compare the #115 pretty-JSON writer of a reth-1.1.5-shaped TransactionSigned { signature, transaction } (0x2336270).

census.py --write OUT [OUT2]   compare OUT/all3 (and OUT2/all3, which must agree), write bodies.bin and census.json
census.py --control OUT        the same selection over OUT/ctl3 (no notx feature)
census.py --register           write the window to research/byte-windows/dep-vendored-crates-p08-reth.json
census.py                      verify census.json and bodies.bin against #115

Selection, relocation masks, the location proof and the comparison are those of
RE-002-node115-deps-wave-alloy-serde/census.py. The FDE set is limited to SELECT, and symbols of the
model crate rethp count as owned so that its derived writer can be selected.
"""
import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
SELECT = (0x2336270,)
SHARD = "research/byte-windows/dep-vendored-crates-p08-reth.json"

spec = importlib.util.spec_from_file_location("alloy_census", HERE.parent / "RE-002-node115-deps-wave-alloy-serde/census.py")
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)
c.PREFIX = "node115-i11389-reth115-"
c.BUILDS = ("all3",)
c.OWNERS["rethp"] = "model crate (reth-primitives 1.1.5 field shapes)"
_require = c.require
c.require = lambda ok, message: _require(bool(ok), message)
_image = c.image


def image():
    data, text, locations, frames, shift = _image()
    return data, text, locations, {a: b for a, b in frames.items() if a in SELECT}, shift


c.image = image
LABEL = ("serde_json PrettyFormatter writer of a reth-1.1.5-shaped TransactionSigned { signature, transaction } "
         "(derived Serialize; keys signature, transaction; model crate rethp, symbol ")


def windows(doc):
    return [dict(
        id=r["id"], label=LABEL + r["symbol"] + ")", component="evm",
        dependency="vendored-crates", target="node115", start=r["start"], end=r["end"],
        target_body_sha256=r["target_body_sha256"],
        source=dict(path=f"{REL}/bodies.bin", encoding="binary", offset=r["source_offset"],
                    length=r["end"] - r["start"], body_sha256=r["source_body_sha256"]),
        source_kind="rustc 1.95.0 ThinLTO build (3 codegen units, features in build.sh) of the vendored Alloy and serde crates and the rethp model crate",
        boundary_basis="Complete .eh_frame .text FDE and complete compiler function",
        evidence=f"{REL}/census.json",
        relocations=dict(path=f"{REL}/census.json", pointer=["records", i, "relocations"]))
        for i, r in enumerate(doc["records"])]


def main(argv):
    if argv[:1] == ["--control"]:
        c.BUILDS = ("ctl3",)
        blob, doc = c.select(argv[1], c.load_registry(ROOT))
        print("control ctl3:", json.dumps(doc["totals"]), "excluded", doc["excluded"])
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
