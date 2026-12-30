"""Rebuild SeqDeserializer<Copied<Iter<u8>>, rmp_serde Error>::next_element_seed::<PhantomData<ExchangeCounters>>
(0x3b6c150) with the committed RE-008-fam-a-order-decoders state harness and compare it with node 115.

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

BUILD = ROOT / "research/work-items/RE-008-fam-a-order-decoders/build.sh"
TOKEN = "17next_element_seedINtNtB1f_6marker11PhantomDataNtNtCs7SyQzl6X3oE_12fam_a_decode4exch16ExchangeCountersEE"
EXPECTED = dict()
EXPECTED[0x3B6C150] = (TOKEN, "serde_core 1.0.229 <SeqDeserializer<Copied<slice::Iter<u8>>, rmp_serde::decode::Error> as "
                       "SeqAccess>::next_element_seed::<PhantomData<ExchangeCounters>> (0x100-byte value), element 10 (ctr) "
                       "of the Locus byte-string sequence reader 0x2fc21d0 (its only caller); calls "
                       "ExchangeCounters::deserialize::<U8Deserializer> 0x3c31040")
COMPONENT = dict([(0x3B6C150, "exchange")])
REL = HERE.relative_to(ROOT).as_posix()
SHARD = ROOT / "research/byte-windows/deps-exchange-counters-seed-p15.json"
INDEX = ROOT / "research/byte-windows.json"
PREFIX = "node115-p15-exchange-counters-seed-"


def build(out, probe):
    """Run the fam-a state build (ThinLTO, 16 codegen units) and return the optimized objects of the program."""
    target = Path(out).resolve() / HERE.name
    env = dict(os.environ, JOBS=os.environ.get("CARGO_BUILD_JOBS", "1"))
    deps = subprocess.run(["bash", str(BUILD), "state", str(target)], cwd=ROOT, env=env, check=True,
                          capture_output=True, text=True).stdout.strip()
    return sorted(Path(deps).glob("fam_a_decode_bin-*.rcgu.o.rcgu.o"))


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
