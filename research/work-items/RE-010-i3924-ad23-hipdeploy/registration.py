#!/usr/bin/env python3
"""Check only the HIP-3 code and table shards against a temporary registry."""
import argparse
from pathlib import Path
import shutil
import sys
import tempfile

# PYTHONPATH can point to the separately pinned upstream comparator for replay.
sys.path.append(str(Path(__file__).resolve().parents[3] / "tools"))
import byte_progress as bp
import verify as v


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--shard", type=Path, default=v.SHARD, help="path to the code shard copy")
    args = parser.parse_args()
    doc, _, table, _ = v.replay(v.read_target())
    code, data = v.registry(doc["record"], table)
    v.check(code == bp.load_registry(v.ROOT, args.shard), "wrong code shard")
    v.check(data == bp.load_registry(v.ROOT, v.HERE / "data-shard.json"), "wrong data shard")
    lane = v.ROOT / "work/hipdeploy"
    lane.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=lane) as scratch:
        base = Path(scratch)
        packet = v.HERE.relative_to(v.ROOT)
        source = v.SHARD.relative_to(v.ROOT)
        tables = packet / "data-shard.json"
        evidence = [packet / name for name in ("bodies.bin", "tables.bin", "records.json")]
        for item in (Path(v.unwind.TARGET), Path("provenance/artifacts.json"), tables, *evidence):
            (base / item).parent.mkdir(exist_ok=True, parents=True)
            shutil.copyfile(v.ROOT / item, base / item)
        (base / source).parent.mkdir(parents=True)
        shutil.copyfile(args.shard, base / source)
        local = dict(schema_version=1, shards=[str(source), str(tables)],
                     targets={"node115": dict(path=v.unwind.TARGET, sha256=v.SHA)},
                     evidence_sha256={p.as_posix(): v.sha((base / p).read_bytes()) for p in evidence})
        path = "research/byte-windows.json"
        (base / path).write_bytes(v.encode(local))
        totals = bp.load_coverage(base, path, [dict(id="action-dispatch", artifact="node115")])
        body, = totals["windows"]
        outer, proxy = totals["data_windows"]
        v.check(body["relocation_qualified"] and body["bytes"] == 6160
                and body["equal_non_relocation_bytes"] == 5744, "code")
        v.check(outer["raw_equal"] and proxy["raw_equal"]
                and (outer["bytes"], proxy["bytes"]) == (72, 28), "tables")
    print("isolated code and table registry", v.sha(Path(bp.__file__).read_bytes()))
    print(totals["components"]["action-dispatch"], totals["data_totals"]["node115"])


if __name__ == "__main__":
    main()
