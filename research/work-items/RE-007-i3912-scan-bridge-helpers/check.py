"""Rebuild the rayon bridge helpers of four IndexMap scans (0x3ebf5a0, 0x3ebf870, 0x3ebfb40, 0x3ec0620), two IndexMap
for_each sweeps (0x3ec18c0, 0x3ec1a20) and one Vec-of-pairs filter_map collect (0x3ec10b0) and compare them with node 115.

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

ROLE = ("rayon 1.10.0 bridge_producer_consumer::helper<IterProducer<Bucket<User, V>>, MapConsumer<FilterMapConsumer<"
        "ListVecConsumer, F>, Bucket::refs>> for an IndexMap scan collected into %s (stand-in closure and row "
        "fields; only bucket stride, row size and row drop reach this body): fold_with %s, ListVecFolder::complete %s, "
        "join through in_worker %s, reached from par_extend %s for the L1Map collect %s")
ROLE2 = ("rayon 1.10.0 bridge_producer_consumer::helper<IterMutProducer<Bucket<User, V>>, ForEachConsumer<F>> for a "
         "parallel for_each over IndexMap values that updates the field at value offset %s in place (call 0x3674a40 "
         "with the field and a u32 captured by reference), buckets of %s bytes (stand-in value type and field; only "
         "bucket stride, field offset and callee reach this body): join through in_worker %s, reached from %s")
EXPECTED = {
    0x3EBF5A0: ("bridge_producer_consumer6helper", ROLE % (
        "104-byte rows with a Vec of 72-byte elements at 0x18, buckets of 0x98 bytes", "0x3914040", "0x35c3610",
        "0x3b914c0", "0x3d9cb20", "0x3c6d940")),
    0x3EBF870: ("bridge_producer_consumer6helper", ROLE % (
        "64-byte rows with an Option<Vec<16-byte>> at 0x18, buckets of 0x70 bytes", "0x3914680", "0x35c3e40",
        "0x3b90e10", "0x3d9c7d0", "0x3c6dac0")),
    0x3EBFB40: ("bridge_producer_consumer6helper", ROLE % (
        "20-byte rows (alignment 1, no drop; the user keys), buckets of 0x70 bytes", "0x3914f90", "0x35c3b40",
        "0x3b92150", "0x3d9e390", "0x3c6d7b0")),
    0x3EC0620: ("bridge_producer_consumer6helper", ROLE % (
        "56-byte rows with an enum (Vec of 16-byte or BTreeMap) at 0x18, buckets of 0x70 bytes", "0x3915260", "0x35c3710",
        "0x3b90ee0", "0x3d9d790", "0x3c6e0e0")),
    0x3EC18C0: ("bridge_producer_consumer6helper", ROLE2 % ("0x28", "0x98", "0x3b91cb0", "the assets driver 0x44732a0")),
    0x3EC1A20: ("bridge_producer_consumer6helper", ROLE2 % ("0x20", "0x70", "0x3b91230",
                                                         "bridge 0x3ddbb40 of the risk function 0x3bfa110")),
    0x3EC0880: ("bridge_producer_consumer6helper", (
        "rayon 1.10.0 bridge_producer_consumer::helper<IterMutProducer<Bucket<User, V>>, ForEachConsumer<F>> for a "
        "parallel for_each over IndexMap entries (buckets of 0x98 bytes, value at 0, key at 0x80) that calls 0x3cea900 "
        "with the value, a copy of the 20-byte key passed by value and one reference the closure captures (stand-in "
        "value type and callee; only bucket stride, key offset, argument passing and callee reach this body): join "
        "through in_worker 0x3b90d40, reached from the outer helper 0x29f90f0 (0x510-byte elements, map at +0x60) "
        "called by the exchange function 0x2bdf8f0")),
    0x3EC10B0: ("bridge_producer_consumer6helper", (
        "rayon 1.10.0 bridge_producer_consumer::helper<DrainProducer<(&User, &V)>, FilterMapConsumer<ListVecConsumer, F>> "
        "for a Vec of 16-byte (&key, &value) pairs (vec::IntoIter::with_producer 0x457da80) filtered into 22-byte rows "
        "(key, u8, u8) (stand-in closure; only the item size, the out-of-line consume and the row size reach this body): "
        "FilterMapFolder::consume 0x3876b80, ListVecFolder::complete 0x35c3840, join through in_worker 0x3b922f0, "
        "reached from par_extend 0x3d9dda0 for the L1Map collect 0x3c6d480")),
}
COMPONENT = {0x3EBF5A0: "assets", 0x3EBF870: "risk", 0x3EBFB40: "risk", 0x3EC0620: "foundation", 0x3EC18C0: "assets", 0x3EC1A20: "risk", 0x3EC10B0: "exchange", 0x3EC0880: "foundation"}
REL = HERE.relative_to(ROOT).as_posix()
SHARD = ROOT / "research/byte-windows/i3912-scan-bridge-helpers.json"
INDEX = ROOT / "research/byte-windows.json"
PREFIX = "node115-i3912-scan-bridge-"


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


ALREADY = {0x3EC18C0: "node115-retention-entry-layouts-3ec18c0 (RE-004-i3908-retention-entry-layouts)"}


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
