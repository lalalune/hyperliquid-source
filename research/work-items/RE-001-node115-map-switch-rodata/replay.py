"""RE-001 #3929. Replay complete read-only tables of map and set readers."""
import argparse
import json
from collections import defaultdict
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.with_name("RE-001-node115-decoder-switch-rodata")))
import tables

BUILDS = ["seqmap", "dex"]


def check_sources(results):
    """Recover each registered compiler input, including pre-placement bodies."""
    registry = tables.bp.load_registry(tables.ROOT, "research/byte-windows.json")
    code = {r["start"]: r for r in registry["windows"] if r["target"] == "node115"}
    prior = HERE.with_name("RE-002-node115-rmp-inner-fields")
    originals = {r["start"]: r for r in json.loads((prior / "previous.json").read_bytes())}
    files = {}
    restored = 0
    for row, _ in results.values():
        f = int(row["consumer"], 16)
        entry = code[f]
        if (tables.ROOT / entry["source"]["path"]) == prior / "placed.bin":
            entry = originals[f]
            restored += 1
        src = entry["source"]
        path = tables.ROOT / src["path"]
        if path not in files:
            files[path] = path.read_bytes()
        off = src.get("offset", 0)
        raw = files[path][off:off + row["length"]]
        tables.require(entry["end"] == f + len(raw) == f + row["length"]
                       and src["encoding"] == "binary"
                       and tables.digest(raw) == src["body_sha256"] == row["input_sha256"],
                       "different compiler input for " + row["consumer"])
    print(len(results), "registered compiler inputs verified,", restored, "from before placement", flush=True)


def check_siblings(results):
    """Verify every repeated object at each distinct code and data placement."""
    groups = defaultdict(list)
    for a, (r, body) in sorted(results.items()):
        offsets = tuple((off, b) for off, b, _ in r["refs"])
        groups[r["input_sha256"], offsets, len(body)].append((a, int(r["consumer"], 16), body))
    pairs = cells = 0
    for rows in groups.values():
        a, f, body = rows[0]
        for b, g, other in rows[1:]:
            shift = (g - f) - (b - a)
            tables.require(shift and f != g, "indistinguishable placement")
            for off in range(0, len(body), 4):
                x = struct.unpack_from("<i", body, off)[0]
                y = struct.unpack_from("<i", other, off)[0]
                tables.require(y == x + shift, "inconsistent local destination")
                cells += 1
            pairs += 1
    tables.require(pairs > 0, "no sibling controls")
    print(pairs, "additional placements,", cells, "cells reject reuse of first placement", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--discover", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    tables.BUILDS = BUILDS
    tables.SOURCE = (HERE / "linked.bin").relative_to(tables.ROOT).as_posix()
    tables.REPORT = (HERE / "records.json").relative_to(tables.ROOT).as_posix()
    results = tables.compare(args.out, args.discover)
    check_sources(results)
    check_siblings(results)
    tables.register(results, args.register, family="map-switch")
    tables.objdump_check.HERE = HERE
    tables.objdump_check.main()


if __name__ == "__main__":
    main()
