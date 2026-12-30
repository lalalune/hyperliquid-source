"""Rebuild the pretty-JSON UntriggeredOrder writers 0x38d0970 and 0x38d1250 from the trading-state harness of
RE-004-i3908-p02g-order-core-pretty with one change, and compare them with node 115.

The change: the two entry points all::<TrailingStopOrder<PerpMarket>>() and all::<TrailingStopOrder<SpotMarket>>()
in l/src/book.rs are removed, so TrailingStopOrder is serialized only inside UntriggeredOrder and is inlined there.
build() copies the harness into the scratch directory, rewrites its relative paths to this checkout and applies
the change; nothing else differs.

Usage: check.py --out DIR [--write]
--out DIR  scratch directory for the copy and the cargo build
--write    rewrite bodies.bin and records.json, register the windows and pin their digests
Without --write the build must reproduce the committed bodies.bin and records.json.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-config-readers"))
import harness

HARNESS = ROOT / "research/work-items/RE-004-i3908-p02g-order-core-pretty/harness"
REMOVED = ("    all::<TrailingStopOrder<PerpMarket>>();\n", "    all::<TrailingStopOrder<SpotMarket>>();\n")
TOKEN = "trading_state_encoders..book..UntriggeredOrder$LT$M$GT$$GT$9serialize"
ROLE = ("orderbook UntriggeredOrder<M>::serialize for serde_json PrettyFormatter (externally tagged: t = TrailingStop "
        "with TrailingStopOrder {a, b, c, r} inlined, s = Trigger calling TriggerOrder 0x449ca10), element writer of the "
        "pair-store collect_seq %s")
EXPECTED = dict()
EXPECTED[0x38D0970] = (TOKEN, ROLE % "0x4628bc0 (call at 0x4628f7d)")
EXPECTED[0x38D1250] = (TOKEN, ROLE % "0x4619400 (call at 0x46197bd)")
COMPONENT = dict((start, "orderbook") for start in EXPECTED)
REL = HERE.relative_to(ROOT).as_posix()
SHARD = ROOT / "research/byte-windows/fp-orderbook-untriggered-pretty-p15.json"
INDEX = ROOT / "research/byte-windows.json"
PREFIX = "node115-p15-untriggered-order-pretty-"


def prepare(work):
    """Copy the harness, point its relative paths at this checkout and remove the two entry points."""
    copy = work / "harness"
    shutil.rmtree(copy, ignore_errors=True)
    shutil.copytree(HARNESS, copy)
    for name, up in (("Cargo.toml", 4), ("l/Cargo.toml", 5)):
        path = copy / name
        text = path.read_text(encoding="utf-8")
        text = text.replace('"' + "../" * up, '"' + str(ROOT) + "/")
        if up == 4:
            text = text.replace('"../../RE-', '"' + str(ROOT / "research/work-items") + "/RE-")
        path.write_text(text, encoding="utf-8")
    book = copy / "l/src/book.rs"
    text = book.read_text(encoding="utf-8")
    for line in REMOVED:
        harness.require(text.count(line) == 1, "entry point not found: " + line.strip())
        text = text.replace(line, "")
    book.write_text(text, encoding="utf-8")
    return copy


def build(out, probe):
    """cargo build of the changed harness copy (its release profile, save-temps); return the LTO objects."""
    work = Path(out).resolve() / HERE.name
    copy = prepare(work)
    env = dict(os.environ, CARGO_TARGET_DIR=str(work / "target"), RUSTFLAGS="-C save-temps", CARGO_INCREMENTAL="0")
    subprocess.run(["cargo", "+1.95.0", "build", "--quiet", "--release", "--target", "x86_64-unknown-linux-gnu",
                    "--offline", "--locked", "--manifest-path", str(copy / "Cargo.toml")], check=True, env=env,
                   capture_output=True)
    return sorted((work / "target/x86_64-unknown-linux-gnu/release/deps").glob("*_bin-*.rcgu.o.rcgu.o"))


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
