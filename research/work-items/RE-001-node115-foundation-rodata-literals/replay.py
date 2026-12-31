"""Foundation lane: compare complete unmerged read-only literal sections at PC32 references.

Reuses the comparison of RE-001-node115-rust-literal-rodata (replay.compare) with the foundation
harness builds of build.sh instead of the foundation dispatch builds, and writes its own
records, compiled bytes and data-window shards.
"""
import argparse
from collections import Counter
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.with_name("RE-001-node115-rust-literal-rodata")))
_spec = importlib.util.spec_from_file_location(
    "node115_rust_literal_replay", HERE.with_name("RE-001-node115-rust-literal-rodata") / "replay.py")
lit = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(lit)
from dispatch import INDEX, bp, digest, require, scan  # noqa: E402

BUILDS = {
    1: "RE-002-node115-elf-json-struct-readers",
    2: "RE-002-i3929-p01-api-secrets-readers/harness",
    3: "RE-001-node115-foundation-small-map-json-wave4",
    4: "RE-002-node115-vendored-p16-json-readers",
    18: "RE-012-i3912-signed-indexed-download/harness",
    6: "RE-001-node115-foundation-small-map-json-wave2",
    7: "RE-002-node115-elf-rmp-action-readers",
    8: "RE-001-node115-foundation-l1-map-serde-visitors/harness",
    9: "RE-002-node115-elf-rmp-message-readers",
    11: "RE-009-node115-foundation-state-writer-inline-values/probe",
    12: "RE-002-i3929-p12-aqav2-record-json",
    14: "RE-002-i3929-p01-crit-msg-rmp-encoders/harness",
    15: "RE-005-i3912-l1map-rmp-visitors-2/harness",
    16: "RE-001-node115-foundation-registration-retry",
    17: "RE-001-node115-foundation-lock-sender-scope/tokio",
}
REPORT = (HERE / "records.json").relative_to(ROOT).as_posix()
SOURCE = (HERE / "compiled.bin").relative_to(ROOT).as_posix()
lit.BUILDS, lit.REPORT, lit.SOURCE = BUILDS, REPORT, SOURCE


def register(results, write):
    rows, records, data = [], [], bytearray()
    for a, (r, body) in sorted(results.items()):
        records.append(r)
        n = len(body)
        h = digest(body)
        row = dict(id=f"node115-foundation-literal-{a:x}", target="node115", component=r["component"],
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
    report = (json.dumps(dict(target_sha256=scan.SHA256, builds=BUILDS, metrics=stats,
                              sections=records), indent=1, sort_keys=True) + "\n").encode()
    index = json.loads((ROOT / INDEX).read_bytes(), object_pairs_hook=bp.unique_object)
    require(index["targets"]["node115"]["sha256"] == scan.SHA256, "target")
    shards = {}
    for row in rows:
        owner = "fp-" + row["component"]
        if "dependency" in row:
            owner = "dep-" + row["dependency"] + "-" + row["component"]
        path = f"research/data-windows/{owner}-foundation-literal.json"
        shard = shards.setdefault(path, dict(schema_version=1, windows=[], data_windows=[]))
        shard["data_windows"].append(row)
    if write:
        (ROOT / SOURCE).write_bytes(data)
        (ROOT / REPORT).write_bytes(report)
        index["evidence_sha256"].update({SOURCE: digest(data), REPORT: digest(report)})
        for path, shard in sorted(shards.items()):
            (ROOT / path).write_text(json.dumps(shard, separators=(",", ":"), sort_keys=True) + "\n")
            if path not in index.setdefault("shards", []):
                index["shards"].append(path)
        (ROOT / INDEX).write_text(json.dumps(index, indent=2, sort_keys=True) + "\n")
    require((ROOT / SOURCE).read_bytes() == data and (ROOT / REPORT).read_bytes() == report
            and all(bp.load_registry(ROOT, path) == shard and path in index["shards"]
                    for path, shard in shards.items()), "replay")
    print("All input bytes equal without masks. Both shifts and three bit flips per section rejected.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path, help="output directory of build.sh")
    parser.add_argument("--register", action="store_true")
    parser.add_argument("--discover", action="store_true",
                        help="search all currently registered eligible functions")
    args = parser.parse_args()
    register(lit.compare(args.out, args.discover), args.register)
