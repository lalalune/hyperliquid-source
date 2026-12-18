"""Prove switch inputs for registered EVM MessagePack readers in node #115."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.with_name("RE-001-node115-decoder-switch-rodata")))
import tables

require = tables.require


def check_sources(results):
    registry = tables.bp.load_registry(tables.ROOT, "research/byte-windows.json")
    code = {r["start"]: r for r in registry["windows"] if r["target"] == "node115"}
    prior = HERE.with_name("RE-011-i3918-evm-relocations-wave1-115")
    report = json.loads((prior / "previous.json").read_bytes())
    require(report["target_sha256"] == tables.scan.SHA256, "previous target")
    originals = {r["start"]: r for r in report["entries"]}
    bodies = HERE.with_name("RE-011-alt-evm-decoders") / "bodies.bin"
    raw = bodies.read_bytes()
    restored = 0
    for row, _ in results.values():
        f = int(row["consumer"], 16)
        entry = code[f]
        if tables.ROOT / entry["source"]["path"] == prior / "placed.bin":
            entry = originals[f]
            restored += 1
        src = entry["source"]
        off = src.get("offset", 0)
        n = row["length"]
        require(tables.ROOT / src["path"] == bodies and entry["end"] == f+n
                and src["encoding"] == "binary" and src.get("length", n) == n
                and tables.digest(raw[off:off+n]) == src["body_sha256"] == row["input_sha256"],
                "unlinked consumer " + hex(f))
    print(len(results), "original compiler hashes verified,", restored, "before placement")


def targets(row, data):
    """Return local instruction offsets relative to the consumer, removing both VAs."""
    bases = {b for _, b, _ in row["refs"]}
    require(bases == {0, 900, 972, 1872, 1944}, "transaction layout")
    shift = int(row["va"], 16) - int(row["consumer"], 16)
    return [shift + max(b for b in bases if b <= off) + struct.unpack_from("<i", data, off)[0]
            for off in range(0, len(data), 4)]


def check_pairs(results):
    for name, a, b in (("TxEip2930Wire", 0x4daec8, 0x682140),
                       ("TxEip1559Wire", 0x58a384, 0x686804),
                       ("TxEip4844Wire", 0x56a83c, 0x750930),
                       ("TxEip7702Wire", 0x5aecac, 0x680a34)):
        x, y = results[a], results[b]
        require(all(name in r["symbol"] for r, _ in (x, y)) and len(x[1]) == len(y[1])
                and x[0]["length"] != y[0]["length"], "pair identity")
        left, right = targets(*x), targets(*y)
        diff = sum(i != j for i, j in zip(left, right, strict=True))
        require(diff, "interchangeable target offsets")
        print(name, hex(a), hex(b), diff, "of", len(left), "different local destinations")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--discover", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    tables.BUILDS = ["evm"]
    tables.SOURCE = (HERE / "linked.bin").relative_to(tables.ROOT).as_posix()
    tables.REPORT = (HERE / "records.json").relative_to(tables.ROOT).as_posix()
    results = tables.compare(args.out, args.discover)
    check_sources(results)
    check_pairs(results)
    tables.register(results, args.register, family="evm-reader-switch")
    tables.objdump_check.HERE = HERE
    tables.objdump_check.main()


if __name__ == "__main__":
    main()
