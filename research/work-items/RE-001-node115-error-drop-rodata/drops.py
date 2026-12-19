"""Check the twenty placements of two compiled 842-byte drop functions."""
import argparse
from collections import Counter
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.with_name("RE-001-node115-reader-variant-rodata")))
import variants

tables = variants.tables
require = tables.require


def check_inputs(results):
    registry = tables.bp.load_registry(tables.ROOT, "research/byte-windows.json")
    windows = {e["start"]: e for e in registry["windows"] if e["target"] == "node115"}
    counts = Counter()
    code = {}
    first = None
    for a, (row, data) in sorted(results.items()):
        f = int(row["consumer"], 16)
        entry = windows[f]
        src = entry["source"]
        raw = (tables.ROOT / src["path"]).read_bytes()
        if src["encoding"] == "hex":
            raw = bytes.fromhex(raw.decode("ascii"))
        else:
            require(src["encoding"] == "binary", "body encoding")
        off = src.get("offset", 0)
        body = raw[off:off+842]
        require(entry["end"] == f+842 and row["length"] == 842 and len(data) == 900
                and len(body) == 842 and src.get("length", 842) == 842
                and tables.digest(body) == row["input_sha256"] == src["body_sha256"],
                "original compiler input at " + hex(f))
        mode = row["build"]
        counts[mode] += 1
        require(code.setdefault(mode, body) == body, "unexpected third layout")
        require([(i, b) for i, b, _ in row["refs"]] ==
                [(29, 0), (80, 624), (364, 872), (426, 728)], "LEA offsets")
        starts, offsets = variants.offsets(row, data)
        if first is None:
            first = offsets
        require(starts == [0, 624, 728, 872] and offsets == first
                and len(set(offsets)) == 15, "local destinations")
    require(counts == {"drop": 7, "control": 13}, "model counts")
    differences = [i for i, (x, y) in enumerate(zip(code["drop"], code["control"], strict=True))
                   if x != y]
    require(differences == [300, 301, 381, 382, 449], "cross-model negative control")
    require(len({data for _, data in results.values()}) == 20, "duplicate linked section")
    print("20 original input hashes, 7 address and 13 value consumers")
    print("Code differences", differences, "all 225 local destinations agree at 20 placements")
    print("First and last local offsets", first[0], first[-1], "distinct", len(set(first)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--discover", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    tables.BUILDS = ["drop", "control"]
    tables.SOURCE = (HERE / "linked.bin").relative_to(tables.ROOT).as_posix()
    tables.REPORT = (HERE / "records.json").relative_to(tables.ROOT).as_posix()
    results = tables.compare(args.out, args.discover)
    check_inputs(results)
    variants.readers.check_siblings(results)
    tables.register(results, args.register, family="error-drop-switch")
    tables.objdump_check.HERE = HERE
    tables.objdump_check.main()


if __name__ == "__main__":
    main()
