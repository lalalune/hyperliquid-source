"""Rebuild the rayon join jobs of the risk deficit collection (join_context closure, StackJob::run_inline,
StackJob::execute; two copies each) with the committed RE-007-i3912-risk-deficit-bridge probe and compare them
with node 115.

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

PROBE = HERE.parent / "RE-007-i3912-risk-deficit-bridge" / "probe"
TAIL = (" of the risk deficit collection (bridge_producer_consumer::helper<DrainProducer<&[u8; 20]>, "
        "FilterMapConsumer<FlatMapIterConsumer<ListVecConsumer, F>, G>> %s, registered by RE-007-i3912-risk-deficit-bridge)")
JOIN = ("rayon-core 1.12.1 join_context::<call_b, call_b, LinkedList<Vec<48-byte row>>, ...>::{closure}: runs the left "
        "half through the bridge helper, then pops or waits for the right-half StackJob (run_inline %s)" + TAIL)
INLINE = ("rayon-core 1.12.1 StackJob<SpinLatch, call_b closure, LinkedList<Vec<48-byte row>>>::run_inline: calls the "
          "bridge helper and drops the JobResult (list of Vec of 48-byte rows, or the panic payload)" + TAIL)
EXECUTE = ("rayon-core 1.12.1 <StackJob<SpinLatch, call_b closure, LinkedList<Vec<48-byte row>>> as Job>::execute "
           "(reached through the job vtable)" + TAIL)
EXPECTED = dict()
EXPECTED[0x35CD710] = ("17he38ff9ba19e54def", JOIN % ("0x35c5890", "0x3ec0260"))
EXPECTED[0x35CF010] = ("17he38ff9ba19e54def", JOIN % ("0x35c6a20", "0x3ec0cf0"))
EXPECTED[0x35C5890] = ("17hc96203f00211b23f", INLINE % "0x3ec0260")
EXPECTED[0x35C6A20] = ("17hc96203f00211b23f", INLINE % "0x3ec0cf0")
EXPECTED[0x37217C0] = ("17h19d252ae6b64b8b8", EXECUTE % "0x3ec0260")
EXPECTED[0x3718F70] = ("17h19d252ae6b64b8b8", EXECUTE % "0x3ec0cf0")
COMPONENT = dict((start, "risk") for start in EXPECTED)
REL = HERE.relative_to(ROOT).as_posix()
SHARD = ROOT / "research/byte-windows/deps-deficit-bridge-jobs-p15.json"
INDEX = ROOT / "research/byte-windows.json"
PREFIX = "node115-p15-deficit-bridge-job-"


TPOFF32 = 23
_census = harness.census


def census(node, fn):
    """harness.census, with R_X86_64_TPOFF32 fields bound to the thread-local offset stored in the node body
    (minus the field addend; the shared harness resolves every field as PC-relative), so all sites of one TLS
    symbol must name the same thread-local variable."""
    hits = _census(node, fn)
    addend = dict((r["offset"], r["addend"]) for r in fn.relocations if r["kind"] == TPOFF32)
    for m in hits:
        body = node.body(m["start"])
        for row in m["bindings"]:
            if row["kind"] == TPOFF32:
                value = int.from_bytes(body[row["offset"]:row["offset"] + 4], "little", signed=True)
                row["node"] = "tpoff%+d" % (value - addend[row["offset"]])
        m["consistent"] = harness.consistent(m["bindings"])
    return hits


harness.census = census


def build(out, probe):
    """Build the committed deficit-bridge probe (unchanged) and return the per-unit objects of the program."""
    target = Path(out).resolve() / HERE.name
    env = dict(os.environ, CARGO_TARGET_DIR=str(target), RUSTFLAGS="-Csave-temps", CARGO_INCREMENTAL="0")
    for stale in (target / "release/deps").glob("deficit_bridge_probe*"):
        stale.unlink()
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--offline",
                    "--manifest-path", str(PROBE / "Cargo.toml")], cwd=ROOT, env=env, check=True)
    return sorted((target / "release/deps").glob("deficit_bridge_probe-*.rcgu.o"))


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
