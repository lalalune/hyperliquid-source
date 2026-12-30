"""Rebuild three rayon fold_with bodies of IndexMap scans (0x3914680, 0x3914b40, 0x3915260) and compare them with node 115.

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

ROLE = ("rayon 1.10.0 Producer::fold_with<IterProducer<Bucket<User, V>>, MapFolder<FilterMapFolder<ListVecFolder<R>, F>, "
        "Bucket::refs>> of an IndexMap scan whose filter_map closure is the out-of-line call %s (args: captured word, "
        "&user at bucket+0x58, &value at bucket+0); %s; stand-in closure body and row fields, only the call shape, "
        "bucket stride, row size, row None niche and row drop reach this body; called only from the bridge helper %s")
EXPECTED = {
    0x3914680: ("fold_with", ROLE % ("0x38da9e0", "buckets of 0x70 bytes, 64-byte rows with an Option<Vec<16-byte>> at 0x18",
                                   "0x3ebf870")),
    0x3915260: ("fold_with", ROLE % ("0x38d9ee0", "buckets of 0x70 bytes, 56-byte rows (User, L1Map<_, _> of 16-byte "
                                   "entries)", "0x3ec0620")),
}
EXPECTED[0x3914B40] = ("fold_with", ROLE.split(" whose filter_map")[0] + " whose filter_map closure is inlined: skip the "
                      "captured user, L1Map<u64, 24-byte value>::get of a captured key (VecDeque::binary_search_by %s or "
                      "the tree search), keep a nonzero first value word; buckets of 0x70 bytes, 40-byte rows (user, "
                      "captured word, value word); stand-in map value and row types; called only from the bridge helper "
                      "%s" % ("0x45584b0", "0x3ebd5a0"))
COMPONENT = {0x3914680: "risk", 0x3915260: "assets", 0x3914B40: "assets"}
REL = HERE.relative_to(ROOT).as_posix()
SHARD = ROOT / "research/byte-windows/deps-scan-folds-p15.json"
INDEX = ROOT / "research/byte-windows.json"
PREFIX = "node115-p15-scan-fold-"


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


def windows(records):
    return [window(i, r) for i, r in enumerate(records)]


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
    print("registered", len(records), "windows,", sum(r["end"] - r["start"] for r in records), "bytes")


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
