"""Rebuild the staking ValidatorState MessagePack writer 0x36c7110 with the unchanged trading-state harness of
RE-004-i3908-p02g-order-core-pretty and compare it with node 115.

Usage: check.py --out DIR [--write]
--out DIR  scratch directory for the cargo build
--write    rewrite bodies.bin and records.json, register the window and pin its digests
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

HARNESS = ROOT / "research/work-items/RE-004-i3908-p02g-order-core-pretty/harness/Cargo.toml"
TOKEN = "trading_state_encoders..staking..ValidatorState$GT$9serialize"
EXPECTED = dict()
EXPECTED[0x36C7110] = (TOKEN, "staking ValidatorState::serialize for a rmp_serde Serializer (derived Serialize; calls rmp write_str 0x41c6610; "
                       "fields delegations: L1Map<User, Wei>, hot_user, cold_user in the harness model), only caller 0x41c36f8")
COMPONENT = dict((start, "staking") for start in EXPECTED)
REL = HERE.relative_to(ROOT).as_posix()
SHARD = ROOT / "research/byte-windows/fp-staking-validator-state-p15.json"
INDEX = ROOT / "research/byte-windows.json"
PREFIX = "node115-p15-validator-state-"


def build(out, probe):
    """cargo build of the RE-004 harness (release profile of that harness, save-temps); return its LTO objects."""
    target = Path(out).resolve() / HERE.name
    env = dict(os.environ, CARGO_TARGET_DIR=str(target), RUSTFLAGS="-C save-temps", CARGO_INCREMENTAL="0")
    subprocess.run(["cargo", "+1.95.0", "build", "--quiet", "--release", "--target", "x86_64-unknown-linux-gnu",
                    "--offline", "--locked", "--manifest-path", str(HARNESS)], check=True, env=env, capture_output=True)
    return sorted((target / "x86_64-unknown-linux-gnu/release/deps").glob("*_bin-*.rcgu.o.rcgu.o"))


def window(index, record):
    return dict(
        id=PREFIX + format(record["start"], "x"), component=COMPONENT[record["start"]], target="node115",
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
