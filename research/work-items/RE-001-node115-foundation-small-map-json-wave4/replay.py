#!/usr/bin/env python3
"""RE-001 #3906 wave 4. Compare the JSON map readers of #115 that keep a second copy of the visitor result."""
import argparse
import importlib.util
import json
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SHARD = ROOT / "research/byte-windows/foundation-small-map-json-wave4.json"
BUILDS = ("value", "reference", "value_split")
spec = importlib.util.spec_from_file_location(
    "re002_small_map", HERE.parent / "RE-002-node115-elf-json-small-map/replay.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
CREDITED = ("SmallMap::deserialize", "MapVisitor::visit_seq", "MapVisitor::visit_map")


def extract(directory):
    out = {}
    for kind in BUILDS:
        for m in base.Objects(directory / kind / "objects").functions():
            out.setdefault(json.dumps(m, sort_keys=True), m)
    return [out[k] for k in sorted(out)]


def registered():
    """Starts of the #115 windows that other packets hold."""
    main = ROOT / "research/byte-windows.json"
    files = [main] + [ROOT / p for p in json.loads(main.read_bytes())["shards"]]
    return {w["start"] for f in files if f != SHARD and f.is_file()
            for w in json.loads(f.read_bytes())["windows"] if w["target"] == "node115"}


def reduce(proof, taken):
    """New rows, with the models that they and their callers in this family need."""
    rows = {r["start"]: r for r in proof["records"]}
    image = base.Image()
    new = [s for s, r in sorted(rows.items()) if r["role"] in CREDITED and s not in taken]
    keep, todo = set(), list(new)
    callers = {}
    for s, r in rows.items():
        code = image.read(s, r["end"] - s, ".text")
        for _, dest in base.match(proof["models"][r["model"]], code, s, image):
            callers.setdefault(dest, []).append(s)
    seen = set()
    while todo:
        s = todo.pop()
        if s in seen:
            continue
        seen.add(s)
        keep.add(rows[s]["model"])
        if rows[s]["role"] != base.ROOT:
            todo.append(min(callers[s]))
    keep |= {r["model"] for r in rows.values() if r["role"] == "MapVisitor::fmt"}
    return [proof["models"][i] for i in sorted(keep)], new


def prove(models, new):
    proof = base.replay(models)
    rows = {r["start"]: r for r in proof["records"]}
    missing = [hex(s) for s in new if s not in rows]
    base.require(not missing, f"not matched: {missing}")
    return dict(target_sha256=base.SHA, visitors=proof["visitors"], models=proof["models"],
                records=[rows[s] for s in new])


def windows(proof):
    path = HERE.relative_to(ROOT).as_posix()
    offsets, at = [], 0
    for m in proof["models"]:
        offsets.append(at)
        at += len(m["body"]) // 2
    out = []
    for r in proof["records"]:
        body = bytes.fromhex(proof["models"][r["model"]]["body"])
        out.append(dict(
            id=f"node115-fp-small-map-json-w4-{r['start']:x}",
            label=f"JSON reader of the 64-entry pair map ({r['role']}, {r['start']:#x})",
            component="foundation", target="node115", start=r["start"], end=r["end"],
            target_body_sha256=r["sha256"],
            source=dict(path=f"{path}/bodies.bin", encoding="binary", offset=offsets[r["model"]],
                        length=len(body), body_sha256=base.digest(body)),
            source_kind="Independent Rust 1.95.0 layout model",
            boundary_basis="Complete #115 FDE, reached from the visitor vtable by call edges with matching roles, constants and switch tables",
            evidence=f"{path}/records.json",
            relocations=dict(path=f"{path}/records.json", pointer=["models", r["model"], "fields"])))
    return dict(schema_version=1, windows=out)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs="*", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    records, bodies = HERE / "records.json", HERE / "bodies.bin"
    if args.builds:
        compiled = extract(args.builds[0])
        for build in args.builds[1:]:
            base.require(extract(build) == compiled, "object drift")
        print("compiled", len(compiled), flush=True)
    if args.write:
        base.require(len({b.resolve() for b in args.builds}) == 2, "two builds required")
        proof = prove(*reduce(base.replay(compiled), registered()))
        records.write_text(json.dumps(proof, separators=(",", ":")) + "\n")
        bodies.write_bytes(base.image_of(proof["models"]))
        SHARD.write_text(json.dumps(windows(proof), separators=(",", ":")) + "\n")
    saved = json.loads(records.read_bytes())
    if args.builds:
        have = {json.dumps(m, sort_keys=True) for m in compiled}
        base.require(all(json.dumps(m, sort_keys=True) in have for m in saved["models"]), "model not compiled")
    proof = prove(saved["models"], [r["start"] for r in saved["records"]])
    base.require(json.loads(json.dumps(proof)) == saved, "records drift")
    base.require(bodies.read_bytes() == base.image_of(proof["models"]), "bodies drift")
    base.require(json.loads(SHARD.read_bytes()) == windows(proof), "shard drift")
    rows = proof["records"]
    print(HERE.name, base.SHA, "builds", len(args.builds), flush=True)
    print("windows", len(rows), "bytes", sum(r["end"] - r["start"] for r in rows),
          "outside relocations", sum(r["outside"] for r in rows), "raw equal", sum(r["raw_equal"] for r in rows),
          "ambiguous", sum(r["fits"] > 1 for r in rows), flush=True)
    for role, n in Counter(r["role"] for r in rows).most_common():
        print(f"  {role}: {n}", flush=True)


if __name__ == "__main__":
    main()
