"""Rebuild the four MessagePack writers of the Clearinghouse ReferenceOracle record (0x366fbf0, 0x50bba10,
0x366ff50, 0x50bbd70) with the probe of this packet and compare them with node 115.

Usage: check.py --out DIR [--write]
--out DIR  scratch directory for the build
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

BUILD = HERE / "build.sh"
TOKEN = "replies..ror..Ror$u20$as$u20$serde_core..ser..Serialize$GT$9serialize"
BORROWED = ("ReferenceOracle::serialize::<&mut rmp_serde::Serializer<&mut FallibleWriter>> (derived Serialize, keys ktm, utl, roc and "
            "pxdg, pxdg skipped when empty) as the ror field of the fallible Clearinghouse Oracle writer %s")
OWNED = ("ReferenceOracle::serialize::<&mut rmp_serde::Serializer<Vec<u8>>> (derived Serialize, keys ktm, utl, roc and "
         "pxdg, pxdg skipped when empty) as the ror field of the owned Clearinghouse Oracle writer %s")
EXPECTED = dict()
EXPECTED[0x366FBF0] = (TOKEN, BORROWED % "copy 0x38b9390")
EXPECTED[0x50BBA10] = (TOKEN, BORROWED % "0x5180a30")
EXPECTED[0x366FF50] = (TOKEN, OWNED % "copy 0x38b8ee0")
EXPECTED[0x50BBD70] = (TOKEN, OWNED % "0x5180290")
COMPONENT = dict((start, "risk") for start in EXPECTED)
REL = HERE.relative_to(ROOT).as_posix()
SHARD = ROOT / "research/byte-windows/fp-risk-reference-oracle-p15.json"
INDEX = ROOT / "research/byte-windows.json"
PREFIX = "node115-p15-reference-oracle-"


def build(out, probe):
    """Run build.sh (ThinLTO, 16 codegen units) and return the optimized objects of the probe crate."""
    target = Path(out).resolve() / HERE.name
    objects = subprocess.run(["bash", str(BUILD), str(target)], cwd=ROOT, check=True,
                             capture_output=True, text=True).stdout.strip()
    return sorted(Path(objects).glob("replies.replies.*-cgu.*.rcgu.o"))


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
