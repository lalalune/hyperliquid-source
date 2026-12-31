#!/usr/bin/env python3
"""RE-001 #3906 Wave 3: Rebuild additional node #115 SmallMap JSON reader & drop FDEs."""
from __future__ import annotations

import argparse
import collections
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "re002_sm_replay", HERE.parent / "RE-002-node115-elf-json-small-map/replay.py"
)
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)


def extract_all(directory: Path) -> list[dict]:
    out = {}
    for kind in ("value", "reference"):
        for m in base.Objects(directory / kind / "objects").functions():
            out.setdefault(json.dumps(m, sort_keys=True), m)
    for m in base.Objects(directory / "drop_ref" / "objects").functions():
        if m["role"] in ("drop Result<SmallMap>", "BTreeMap::drop", "VecDeque::drop", "drop VecDeque"):
            out.setdefault(json.dumps(m, sort_keys=True), m)
    return [out[k] for k in sorted(out)]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs="*", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    records, bodies = HERE / "records.json", HERE / "bodies.bin"
    if args.builds:
        compiled = extract_all(args.builds[0])
        for build in args.builds[1:]:
            base.require(extract_all(build) == compiled, "object drift")
    else:
        compiled = json.loads(records.read_bytes())["models"]
    proof = base.replay(compiled)
    if args.write:
        base.require(len({b.resolve() for b in args.builds}) == 2, "two builds required")
        records.write_text(json.dumps(proof, separators=(",", ":")) + "\n")
        bodies.write_bytes(base.image_of(proof["models"]))
    base.require(
        json.loads(records.read_bytes()) == proof and bodies.read_bytes() == base.image_of(proof["models"]),
        "packet drift",
    )
    print(HERE.name, base.SHA, "builds", len(args.builds), flush=True)
    print("compiled", len(compiled), "used", len(proof["models"]), "visitors", proof["visitors"], flush=True)
    for name in ("records", "support"):
        rows = proof[name]
        size = sum(r["end"] - r["start"] for r in rows)
        print(
            name, len(rows), "bytes", size,
            "outside", sum(r["outside"] for r in rows),
            "raw_equal", sum(r["raw_equal"] for r in rows),
            "ambiguous", sum(r["fits"] > 1 for r in rows),
        flush=True)
    for kind, n in collections.Counter(r["role"] for r in proof["records"]).most_common():
        print(f"  {kind}: {n} matched, {len(proof['unmatched'].get(kind, ()))} reached open", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
