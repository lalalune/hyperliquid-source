"""Recover .rodata from walked-map readers, result drops and HIP-3 visitors."""
import argparse
from collections import Counter
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
PACKETS = HERE.parent
spec = importlib.util.spec_from_file_location(
    "map_readers", PACKETS / "RE-001-node115-map-switch-rodata/replay.py")
readers = importlib.util.module_from_spec(spec)
spec.loader.exec_module(readers)
tables = readers.tables
require = tables.require


def unplace_drop(body, item, consumer):
    """Undo only the recorded placements in the earlier compiler evidence."""
    require(item["source_body_sha256"] == tables.digest(body), "placed drop hash")
    raw = bytearray(body)
    count = 0
    for field in item["relocations"]:
        if not field["placed"]:
            continue
        off = field["offset"]
        require(field["width"] == 4 and field["addend"] == -4 and
                (field["kind"], field["symbol"]) in
                ((4, "_Unwind_Resume"), (9, "_rjem_sdallocx")), "unexpected binding")
        dest = int(field["resolved_va"], 16)
        require(struct.unpack_from("<i", raw, off)[0] == dest - consumer - off - 4,
                "incorrect placed field")
        raw[off:off+4] = bytes(4)
        count += 1
    return tables.digest(raw), count


def check_sources(results):
    registry = tables.bp.load_registry(tables.ROOT, "research/byte-windows.json")
    code = {r["start"]: r for r in registry["windows"] if r["target"] == "node115"}
    drop = {}
    for wave in (2, 3):
        directory = PACKETS / f"RE-001-i3906-foundation-l1map-drops-wave{wave}"
        report = json.loads((directory / "verify_result.json").read_bytes())
        require(report["target_sha256"] == tables.scan.SHA256, "drop target")
        drop[directory] = {r["start"]: r for r in report["records"]}
    twap = PACKETS / "RE-006-twap-seq-1846b90"
    report = json.loads((twap / "windows.json").read_bytes())
    require(report["target"]["sha256"] == tables.scan.SHA256, "tracker target")
    inputs = {r["start"]: r["raw_sha256"] for r in report["comparisons"]}
    counts = Counter()
    fields = 0
    files = {}
    for row, _ in results.values():
        f = int(row["consumer"], 16)
        entry = code[f]
        src = entry["source"]
        path = tables.ROOT / src["path"]
        if path not in files:
            files[path] = path.read_bytes()
        off = src.get("offset", 0)
        raw = files[path][off:off + row["length"]]
        digest = tables.digest(raw)
        require(entry["end"] == f + len(raw) == f + row["length"]
                and src["encoding"] == "binary" and src["body_sha256"] == digest,
                "registry source")
        if path.parent in drop:
            item = drop[path.parent][f]
            require(item["length"] == len(raw) and item["source_offset"] == off, "drop bounds")
            digest, n = unplace_drop(raw, item, f)
            fields += n
            counts["drop"] += 1
        elif path.parent == twap:
            digest = inputs[f]
            counts["tracker"] += 1
        else:
            counts["direct"] += 1
        require(row["input_sha256"] == digest, "unlinked input " + hex(f))
    print("Compiler hashes", dict(sorted(counts.items())), fields, "prior placed fields checked")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--discover", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    tables.BUILDS = ["walked", "rows"]
    tables.SOURCE = (HERE / "linked.bin").relative_to(tables.ROOT).as_posix()
    tables.REPORT = (HERE / "records.json").relative_to(tables.ROOT).as_posix()
    results = tables.compare(args.out, args.discover)
    check_sources(results)
    readers.check_siblings(results)
    tables.register(results, args.register, family="walked-switch")
    tables.objdump_check.HERE = HERE
    tables.objdump_check.main()


if __name__ == "__main__":
    main()
