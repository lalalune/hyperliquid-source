"""Rebuild the rayon collect helper and fold of the L1Map (key, BTreeMap) collect and compare them with node 115.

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
    0x3EC1350: ("bridge_producer_consumer6helper", (
        "rayon 1.10.0 bridge_producer_consumer::helper<IterProducer<&K>, MapConsumer<CollectConsumer<(K, V)>, F>> for a "
        "parallel map of 8-byte items into 40-byte rows (stand-in K = (u64, bool), V = BTreeMap; only the item size, "
        "the row size and drop and the out-of-line fold reach this body): fold 0x37131a0, join through in_worker "
        "0x3b91590, CollectReducer::reduce 0x3657e80, reached from collect_with_consumer 0x4301b30 <- par_extend "
        "0x3d9c4b0 <- the L1Map collect 0x3c6d620 of the risk function 0x446c200")),
    0x37131A0: ("consume_iter", (
        "rayon 1.10.0 MapFolder<CollectResult<(K, V)>, F>::consume_iter over 8-byte items: calls the out-of-line "
        "closure shim 0x44dcd90 (not compared), writes 40-byte rows (one-byte niche at +8, BTreeMap at +0x10) and "
        "panics when the target is full (stand-in K, V and closure), for the helper 0x3ec1350")),
    0x3EBDF70: ("bridge_producer_consumer6helper", (
        "rayon 1.10.0 bridge_producer_consumer::helper<IterProducer<Row>, MapConsumer<FilterConsumer<MapConsumer<"
        "SumConsumer<usize>, one>, P>, G>> for a parallel count of 0xa0-byte rows whose Option<[u8; 20]> at +0x78 equals "
        "a key the filter closure captures by reference (stand-in row type and map stage; only the row size, the field "
        "offset, the three-word consumer and the checked +1 reach this body): fold inlined, join through in_worker "
        "0x3b91150, reached from the bridge callback 0x3ddbac0 called from 12 sites, 0x55dad50 proved exchange")),
}
COMPONENT = {0x3EC1350: "risk", 0x37131A0: "risk", 0x3EBDF70: "exchange"}
REL = HERE.relative_to(ROOT).as_posix()
SHARD = ROOT / "research/byte-windows/i3912-l1map-book-collect.json"
INDEX = ROOT / "research/byte-windows.json"
PREFIX = "node115-i3912-l1map-book-collect-"


def build(out, probe):
    """Build the probe and return the per-unit objects of the program."""
    target = Path(out).resolve() / HERE.name
    env = {**os.environ, "CARGO_TARGET_DIR": str(target), "RUSTFLAGS": "-Csave-temps", "CARGO_INCREMENTAL": "0"}
    for stale in (target / "release/deps").glob("l1map_par_dedup*"):
        stale.unlink()
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--offline",
                    "--manifest-path", str(probe / "Cargo.toml")], cwd=ROOT, env=env, check=True)
    return sorted((target / "release/deps").glob("l1map_par_dedup_probe-*.rcgu.o"))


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


ALREADY = {}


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
