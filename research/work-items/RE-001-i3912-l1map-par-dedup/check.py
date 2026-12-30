"""Rebuild Vec::dedup_by of the L1Map parallel collect at 0x3c6dc40 and compare it with node 115.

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

def dedup(collect, entry, value):
    return ("dedup_by", "alloc (rustc-1.95.0-sysroot) Vec::dedup_by keeping the last value per 20-byte key, "
            "%s, for the L1Map parallel collect %s [%s]" % (entry, collect, value))


EXPECTED = {
    0x3D9B730: dedup("0x3c6dc40", "56-byte entries", "stand-in value type"),
    0x3D99FF0: dedup("0x3c6d7b0", "20-byte entries", "unit value"),
    0x3D9B560: dedup("0x3c6df60", "48-byte entries", "stand-in value: a Vec of 48-byte plain elements"),
}
REL = HERE.relative_to(ROOT).as_posix()
SHARD = ROOT / "research/byte-windows/dep-rust-alloc-02.json"
INDEX = ROOT / "research/byte-windows.json"
PREFIX = "node115-i3912-l1map-par-dedup-"


def build(out, probe):
    """Build the probe and return the per-unit objects of the program, which holds the clone after ThinLTO."""
    target = Path(out).resolve() / HERE.name
    env = {**os.environ, "CARGO_TARGET_DIR": str(target), "RUSTFLAGS": "-Csave-temps"}
    for stale in (target / "release/deps").glob("l1map_par_dedup*"):
        stale.unlink()
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--offline",
                    "--manifest-path", str(probe / "Cargo.toml")], cwd=ROOT, env=env, check=True)
    return sorted((target / "release/deps").glob("l1map_par_dedup_probe-*.rcgu.o"))


def window(index, record):
    return dict(
        id=PREFIX + format(record["start"], "x"), component="foundation", dependency="rust-alloc", target="node115",
        start=record["start"], end=record["end"],
        label="%s (0x%x)" % (EXPECTED[record["start"]][1], record["start"]), source_kind="sysroot-crate rebuild",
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
    shard = json.loads(SHARD.read_text(encoding="utf-8"))
    shard["windows"] = [w for w in shard["windows"] if not w["id"].startswith(PREFIX)]
    shard["windows"] += windows(records)
    SHARD.write_text(json.dumps(shard, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")
    index = json.loads(INDEX.read_text(encoding="utf-8"))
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
