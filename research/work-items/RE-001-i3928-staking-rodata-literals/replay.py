"""Staking lane: compare complete unmerged read-only literal sections at PC32 references.

Reuses compare() of RE-001-node115-rust-literal-rodata unchanged, as RE-001-i3925-vaults-rodata-literals does, with
the objects that collect.py keeps from the staking packet builds of RE-002-i11364-staking-unwind-115/capture/builds.json
instead of the foundation dispatch builds. Writes its own records, compiled bytes and data-window shards.

  replay.py OUT [--register]
"""
import argparse
from collections import Counter
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
LIT = HERE.with_name("RE-001-node115-rust-literal-rodata")
sys.path.insert(0, str(LIT))
_spec = importlib.util.spec_from_file_location("node115_rust_literal_replay", LIT / "replay.py")
lit = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(lit)
from dispatch import INDEX, bp, digest, require, scan  # noqa: E402

REPORT = (HERE / "records.json").relative_to(ROOT).as_posix()
SOURCE = (HERE / "compiled.bin").relative_to(ROOT).as_posix()
lit.REPORT, lit.SOURCE = REPORT, SOURCE
lit.require = lambda condition, message: require(bool(condition), message)  # tools/byte_progress.require now wants a bool


def builds(out):
    rows = {}
    for line in (out / "builds.tsv").read_text(encoding="utf-8").splitlines():
        k, packet, count, _ = line.split("\t", 3)
        if int(count):
            rows[100 + int(k)] = packet
    return rows


def register(results, write):
    rows, records, data = [], [], bytearray()
    for a, (r, body) in sorted(results.items()):
        records.append(r)
        n = len(body)
        h = digest(body)
        row = dict(id=f"node115-staking-literal-{a:x}", target="node115", component=r["component"],
                   label="Rust literal for " + r["consumer"], section=".rodata", address=a, size=n,
                   target_body_sha256=h,
                   source=dict(path=SOURCE, encoding="binary", offset=len(data), length=n, body_sha256=h),
                   source_kind="rustc 1.95.0 unmerged data",
                   boundary_basis="Complete relocation-free input section and PC32 reference",
                   evidence=REPORT, relocations=None)
        if r["dependency"]:
            row["dependency"] = r["dependency"]
        rows.append(row)
        data.extend(body)
    counts = Counter(r["consumer"] for r in records)
    stats = dict(bytes=len(data), sections=len(rows), consumers=len(counts),
                 distinct_payloads=len({digest(b) for _, b in results.values()}),
                 components=dict(sorted(Counter(r["component"] for r in records).items())),
                 builds=dict(sorted(Counter(r["build"] for r in records).items())),
                 instructions=dict(sorted(Counter(r["op"] for r in records).items())))
    print("node #115", scan.SHA256)
    print(json.dumps(stats, sort_keys=True), digest(data))
    report = (json.dumps(dict(target_sha256=scan.SHA256, builds={str(k): v for k, v in lit.BUILDS.items()},
                              metrics=stats, sections=records), indent=1) + "\n").encode()
    index = json.loads((ROOT / INDEX).read_bytes(), object_pairs_hook=bp.unique_object)
    require(index["targets"]["node115"]["sha256"] == scan.SHA256, "target")
    shards = {}
    for row in rows:
        owner = "fp-" + row["component"]
        if "dependency" in row:
            owner = "dep-" + row["dependency"] + "-" + row["component"]
        path = f"research/data-windows/{owner}-staking-literal.json"
        shard = shards.setdefault(path, dict(schema_version=1, windows=[], data_windows=[]))
        shard["data_windows"].append(row)
    if write:
        (ROOT / SOURCE).write_bytes(data)
        (ROOT / REPORT).write_bytes(report)
        index["evidence_sha256"].update({SOURCE: digest(data), REPORT: digest(report)})
        for path, shard in sorted(shards.items()):
            (ROOT / path).write_text(json.dumps(shard, separators=(",", ":")) + "\n", encoding="utf-8")
            if path not in index.setdefault("shards", []):
                index["shards"].append(path)
        (ROOT / INDEX).write_text(json.dumps(index, indent=2) + "\n", encoding="utf-8")
    require((ROOT / SOURCE).read_bytes() == data and (ROOT / REPORT).read_bytes() == report
            and all(bp.load_registry(ROOT, path) == shard and path in index["shards"]
                    for path, shard in shards.items()), "replay")
    print("All input bytes equal without masks. Both shifts and three bit flips per section rejected.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("out", type=Path, help="output directory of collect.py")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    lit.BUILDS = builds(args.out)
    register(lit.compare(args.out, True), args.register)
