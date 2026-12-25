"""Compare the two-base JSON Action switches and distinguish ASCII and tag slots."""
import argparse
from collections import Counter
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.with_name("RE-001-node115-reader-variant-rodata")))
import variants

tables = variants.tables
require = tables.require
FAMILY = "action-json"
BUILDS = ["upper", "ref"]


def verify(results, out):
    variants.check_sources(results, out)
    node = tables.scan.Node()
    groups = []
    for a, f, size in ((0x609a2c, 0x2bd34f0, 11126), (0x79a7fc, 0x36bf4f0, 11072)):
        row, body = results[a]
        bases, local = variants.offsets(row, body)
        require(int(row["consumer"], 16) == f and row["length"] == size
                and bases == [0, 132] and len(local) == 125 and row["secondary_cells"] == 92,
                "JSON section")
        require(node.read(f+196, 10) == bytes.fromhex("448d47a54183f8200f87"), "unsigned ASCII guard")
        require(node.read(f+217, 10) == bytes.fromhex("4e6304864901f041ffe0"), "indexed dispatch")
        tokens, tags = local[:33], local[33:]
        common = tokens[1]
        special = {chr(c): dest for c, dest in enumerate(tokens, 91) if dest != common}
        require(list(special) == list("[fnt{") and len(set(tokens)) == 6
                and len(set(tags)) == 92, "ASCII partition or tag count")
        print(hex(f), hex(a), "special", special, "other", common, "tag endpoints", tags[0], tags[-1])
        groups.append((tokens, tags))
    for i, expected in enumerate(({-4: 3, -2: 29, 0: 1}, {-54: 70, -29: 17, -4: 5})):
        deltas = Counter(y-x for x, y in zip(groups[0][i], groups[1][i], strict=True))
        require(deltas == expected, "case movement")
        print("second minus first local offsets", sorted(deltas.items()))
    require(len(results) == 3, "section count")
    row, body = results[0x7a45c8]
    bases, local = variants.offsets(row, body)
    require(row["consumer"] == "0x3960480" and row["length"] == 5179
            and bases == [0, 88] and len(local) == 44 and row["secondary_cells"] == 22
            and "ContentDeserializer" in row["symbol"], "content tables")
    first, second = local[:22], local[22:]
    require(len(set(first)) == 22 and len(set(second)) == 7 and set(first).isdisjoint(second)
            and second.count(second[0]) == 14 and second[12:14] == second[14:16],
            "content case groups")
    print("content destinations", first, second)
    for a, (row, body) in sorted(results.items()):
        row["symbol"] = re.sub(r"17h[0-9a-f]{16}E$", "", row["symbol"])
        print(hex(a), row["consumer"], row["build"], len(body), row["length"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--discover", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    tables.BUILDS = BUILDS
    tables.SOURCE = (HERE / "linked.bin").relative_to(tables.ROOT).as_posix()
    tables.REPORT = (HERE / "records.json").relative_to(tables.ROOT).as_posix()
    results = tables.compare(args.out, args.discover)
    verify(results, args.out)
    tables.register(results, args.register, family=FAMILY)
    tables.objdump_check.HERE = HERE
    tables.objdump_check.main()


if __name__ == "__main__":
    main()
