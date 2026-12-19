"""Replay the CPU, process and runtime switches in the sysinfo probe."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.with_name("RE-001-node115-decoder-switch-rodata")))
import tables

require = tables.require


def originals(results):
    registry = tables.bp.load_registry(tables.ROOT, "research/byte-windows.json")
    code = {r["start"]: r for r in registry["windows"] if r["target"] == "node115"}
    census = HERE.with_name("RE-002-node115-thinlto-std-vendor-census")
    for a, (row, _) in sorted(results.items()):
        f = int(row["consumer"], 16)
        entry = code[f]
        path = tables.ROOT / entry["evidence"]
        src = entry["source"]
        off = src.get("offset", 0)
        n = row["length"]
        raw = (tables.ROOT / src["path"]).read_bytes()[off:off+n]
        require(tables.digest(raw) == src["body_sha256"] and len(raw) == n, "registry source")
        if path.parent.name in ("RE-002-node115-thinlto-constant-references", census.name):
            # The constant-reference update partially placed its code. Use the census input.
            record, = [r for r in json.loads((census / "census.json").read_bytes())["records"]
                       if r["start"] == f]
            off = record["source_offset"]
            original = (census / "bodies.bin").read_bytes()[off:off+n]
            require(record["end"] == f+n and record["target_body_sha256"] == entry["target_body_sha256"]
                    and tables.digest(original) == record["source_body_sha256"], "census")
            digest = record["source_body_sha256"]
        else:
            report = json.loads(path.read_bytes())
            require(report["target_sha256"] == tables.scan.SHA256, "linked target")
            link, = [r for r in report["records"] if r["start"] == f]
            require(link["sha256"] == src["body_sha256"] and link["length"] == n, "linked extent")
            digest = link["unlinked_sha256"]
        require(digest == row["input_sha256"], "different unlinked body " + hex(f))
        print(hex(a), row["consumer"], row["size"], sorted({b for _, b, _ in row["refs"]}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--discover", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    tables.BUILDS = ["sys"]
    tables.SOURCE = (HERE / "linked.bin").relative_to(tables.ROOT).as_posix()
    tables.REPORT = (HERE / "records.json").relative_to(tables.ROOT).as_posix()
    results = tables.compare(args.out, args.discover)
    originals(results)
    tables.register(results, args.register, family="sysinfo-switch")
    tables.objdump_check.HERE = HERE
    tables.objdump_check.main()


if __name__ == "__main__":
    main()
