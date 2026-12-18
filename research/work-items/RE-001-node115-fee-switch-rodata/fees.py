"""Rebuild node #115 fee state switches and distinguish shared reader layouts."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.with_name("RE-001-node115-decoder-switch-rodata")))
import tables

require = tables.require


def verify_inputs(results):
    registry = tables.bp.load_registry(tables.ROOT, "research/byte-windows.json")
    code = {r["start"]: r for r in registry["windows"] if r["target"] == "node115"}
    prior = HERE.with_name("RE-002-node115-sysroot-imports-link")
    originals = {r["start"]: r for r in json.loads((prior / "previous.json").read_bytes())}
    for row, _ in results.values():
        f = int(row["consumer"], 16)
        entry = code[f]
        if tables.ROOT / entry["source"]["path"] == prior / "linked-code.bin":
            entry = originals[f]
            require(entry["target_body_sha256"] == code[f]["target_body_sha256"], "prior target")
        src = entry["source"]
        n = row["length"]
        off = src.get("offset", 0)
        raw = (tables.ROOT / src["path"]).read_bytes()
        require(entry["end"] == f+n and src.get("length", n) == n and src["encoding"] == "binary"
                and tables.digest(raw[off:off+n]) == src["body_sha256"] == row["input_sha256"],
                "registered compiler body " + hex(f))
        link = entry["relocations"]
        fields = json.loads((tables.ROOT / link["path"]).read_bytes())
        for part in link["pointer"]:
            fields = fields[part]
        for insn, base, _ in row["refs"]:
            field, = [x for x in fields if x["offset"] == insn+3]
            require(field.get("kind", field.get("type")) == 2 and field["width"] == 4
                    and field["addend"] == base-4, "registered PC32 reference " + hex(f))
    print(len(results), "registered input hashes and switch reference fields verified")


def local_offsets(row, data):
    f, start = int(row["consumer"], 16), int(row["va"], 16)
    bases = {b for _, b, _ in row["refs"]}
    offsets = []
    for i, (delta,) in enumerate(struct.iter_unpack("<i", data)):
        if i*4 in bases:
            base = i*4
        offsets.append(start + base + delta - f)
    return sorted(bases), offsets


def compare_siblings(results):
    groups = defaultdict(list)
    for va, (row, body) in sorted(results.items()):
        groups[row["input_sha256"]].append(va)
    for addresses in groups.values():
        if len(addresses) == 1:
            continue
        a, *others = addresses
        first, data = results[a]
        bases, offsets = local_offsets(first, data)
        for b in others:
            row, sibling = results[b]
            require(local_offsets(row, sibling) == (bases, offsets), "local destinations")
            shift = int(row["consumer"], 16) - int(first["consumer"], 16) - (b-a)
            require(shift and all(y-x == shift for (x,), (y,) in zip(struct.iter_unpack("<i", data),
                    struct.iter_unpack("<i", sibling), strict=True)), "sibling displacement")
            print(hex(a), hex(b), len(offsets), "cells shifted by", shift,
                  len(set(offsets)), "distinct local destinations")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--discover", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    tables.BUILDS = ["record", "outer", "tracker"]
    tables.SOURCE = (HERE / "linked.bin").relative_to(tables.ROOT).as_posix()
    tables.REPORT = (HERE / "records.json").relative_to(tables.ROOT).as_posix()
    results = tables.compare(args.out, args.discover)
    # Cargo includes the fresh scratch package path in the crate disambiguator.
    for row, _ in results.values():
        if row["build"] == "tracker":
            name = subprocess.check_output(
                ["c++filt", "-i", "-s", "rust", row["symbol"]], text=True).strip()
            require("alt_state_decode::" in name and "::__Visitor" in name, "tracker symbol")
            row["symbol"] = name
    verify_inputs(results)
    compare_siblings(results)
    bases, left = local_offsets(*results[0x502dec])
    other, right = local_offsets(*results[0x712da8])
    diff = sum(x != y for x, y in zip(left, right, strict=True))
    require(bases == other and diff == 602, "outer reader control")
    print("0x502dec vs 0x712da8", diff, "of", len(left), "different local offsets")
    tables.register(results, args.register, family="fee-switch")
    tables.objdump_check.HERE = HERE
    tables.objdump_check.main()


if __name__ == "__main__":
    main()
