"""Reconstruct the case destinations of the Action readers and their sibling tables."""
import argparse
from collections import Counter
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.with_name("RE-001-node115-reader-variant-rodata")))
import variants

tables = variants.tables
require = tables.require
BUILDS = ["outlined", "input"]
FAMILY = "action-reader"


def call(node, operand):
    code = node.read(operand - 1, 5)
    require(code[0] == 0xe8, "direct call")
    return operand + 4 + struct.unpack_from("<i", code, 1)[0]


def verify(results, out):
    variants.check_sources(results, out)
    node = tables.scan.Node()
    shapes = Counter()
    cases = {}
    for a, (row, body) in sorted(results.items()):
        bases, local = variants.offsets(row, body)
        shapes[row["length"], len(local), len(set(local)), tuple(bases)] += 1
        print(hex(a), row["consumer"], len(local), len(set(local)), bases,
              row["component"], row["dependency"], row["build"])
        # The scratch source path can change rustc's symbol disambiguator.
        row["symbol"] = re.sub(r"17h[0-9a-f]{16}E$", "", row["symbol"])
        if len(local) == 92:
            cases[a] = local
    require(shapes == Counter({
        (8964, 92, 92, (0,)): 1, (8796, 92, 92, (0,)): 1, (8959, 92, 92, (0,)): 2,
        (4371, 30, 17, (0, 60, 80, 100)): 2, (5733, 30, 17, (0, 60, 80, 100)): 3,
        (741, 5, 5, (0,)): 6, (479, 5, 5, (0,)): 4, (949, 12, 10, (0,)): 1,
    }), "switch families")
    for a, off, first in (
        (0x79a23c, 89, 0x32a6050), (0x79a3ac, 79, 0x3960480),
        (0x79a51c, 84, 0x3962b50), (0x79a68c, 84, 0x3b6a760),
    ):
        row, body = results[a]
        f = int(row["consumer"], 16)
        require("..Action$GT$11deserialize" in row["symbol"] and call(node, f+off) == first,
                "first call")
        pair = [call(node, f+cases[a][i]+9) for i in (27, 79)]
        expected = [0x3b5bf90, 0x3b5e360] if a == 0x79a3ac else [0x3b5c2e0, 0x3b5e6b0]
        require(pair == expected and pair[::-1] != expected, "outlined variants")
        print(hex(f), "first", hex(first), "27 and 79", *map(hex, pair))
    x, y = 0x79a51c, 0x79a68c
    require(results[x][0]["input_sha256"] == results[y][0]["input_sha256"]
            and cases[x] == cases[y], "identical local offsets")
    deltas = {b-a for (a,), (b,) in zip(struct.iter_unpack("<i", results[x][1]),
                                        struct.iter_unpack("<i", results[y][1]), strict=True)}
    require(deltas == {0x36bd1f0 - 0x36baef0 - (y-x)}, "sibling rebase")
    print("wrong sibling placement differs in every cell by", deltas.pop())
    print("slice relative to content", sorted(Counter(i-j for i, j in
          zip(cases[0x79a23c], cases[x], strict=True)).items()))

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
