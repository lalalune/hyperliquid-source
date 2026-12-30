"""Rebuild the rayon bridge helper 0x3ebd5a0 of an IndexMap scan with 40-byte rows and compare it with node 115.

The probe is a copy of research/work-items/RE-007-p15-scan-folds/probe (its fold_with 0x3914b40 is registered there).

Usage: check.py --out DIR [--write]
--out DIR  scratch directory for the cargo build
--write    rewrite bodies.bin and records.json, register the windows and pin their digests
Without --write the build must reproduce the committed bodies.bin and records.json.
"""
import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-config-readers"))
import harness

EXPECTED = {
    0x3EBD5A0: ("bridge_producer_consumer6helper", (
        "rayon 1.10.0 bridge_producer_consumer::helper<IterProducer<Bucket<User, V>>, MapConsumer<FilterMapConsumer<"
        "ListVecConsumer, F>, Bucket::refs>> for an IndexMap scan collected into 40-byte rows (alignment 8, no drop), "
        "buckets of 0x70 bytes (only bucket stride, row size and row drop reach this body): fold_with 0x3914b40, "
        "ListVecFolder::complete 0x35c3d40, join through in_worker 0x3b91080, reached from par_extend 0x3d9d170 for "
        "the L1Map collect 0x3c6ddd0 (caller 0x3bf4430)")),
}
COMPONENT = {0x3EBD5A0: "assets"}
REL = HERE.relative_to(ROOT).as_posix()
SHARD = ROOT / "research/byte-windows/i3912-scan-helper-40b-rows.json"
INDEX = ROOT / "research/byte-windows.json"
PREFIX = "node115-i3912-scan-helper40-"


def build(out, probe):
    """Build the probe and return the per-unit objects of the program."""
    target = Path(out).resolve() / HERE.name
    env = {**os.environ, "CARGO_TARGET_DIR": str(target), "RUSTFLAGS": "-Csave-temps"}
    for stale in (target / "release/deps").glob("scan_bridge_probe*"):
        stale.unlink()
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--offline",
                    "--manifest-path", str(probe / "Cargo.toml")], cwd=ROOT, env=env, check=True)
    return sorted((target / "release/deps").glob("scan_bridge_probe-*.rcgu.o"))


def window(index, record):
    return dict(
        id=PREFIX + format(record["start"], "x"), component=COMPONENT[record["start"]], dependency="vendored-crates", target="node115",
        start=record["start"], end=record["end"],
        label="%s (0x%x)" % (EXPECTED[record["start"]][1], record["start"]), source_kind="independent Rust rebuild",
        target_body_sha256=record["target_body_sha256"],
        boundary_basis="Complete node #115 .text FDE body (%d B) and whole rustc 1.95.0 function section"
        % (record["end"] - record["start"]),
        evidence=REL + "/records.json",
        source=dict(path=REL + "/bodies.bin", encoding="binary", offset=record["source_offset"],
                    length=record["source_length"], body_sha256=record["source_body_sha256"]),
        relocations=dict(path=REL + "/records.json", pointer=["records", index, "relocations"]))


ALREADY = dict()


def windows(records):
    """Windows to register; extents already registered from another compiled packet stay compared here only."""
    return [window(i, r) for i, r in enumerate(records) if r["start"] not in ALREADY]


def register(records):
    shard = json.loads(SHARD.read_text(encoding="utf-8")) if SHARD.exists() else dict(schema_version=1, windows=[])
    shard["windows"] = [w for w in shard["windows"] if not w["id"].startswith(PREFIX)]
    shard["windows"] += windows(records)
    SHARD.write_text(json.dumps(shard, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")
    index = json.loads(INDEX.read_text(encoding="utf-8"))
    if SHARD.relative_to(ROOT).as_posix() not in index["shards"]:
        index["shards"].append(SHARD.relative_to(ROOT).as_posix())
    for name in ("bodies.bin", "records.json"):
        index["evidence_sha256"][REL + "/" + name] = harness.sha((HERE / name).read_bytes())
    INDEX.write_text(json.dumps(index, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")
    kept = [r for r in records if r["start"] not in ALREADY]
    print("registered", len(kept), "windows,", sum(r["end"] - r["start"] for r in kept), "bytes")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    harness.build = build
    records = harness.run(HERE, EXPECTED, args.write, args.out)
    if args.write:
        register(records)


if __name__ == "__main__":
    main()
