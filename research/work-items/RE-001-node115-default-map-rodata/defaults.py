"""Place the five switch bases of the AgentTracker and staking readers in #115."""
import argparse
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.with_name("RE-001-node115-reader-variant-rodata")))
import variants

tables = variants.tables
require = tables.require


def verify(results, out):
    variants.check_sources(results, out)
    variants.readers.check_siblings(results)
    expected = {"agent": (2, 1944, 1968, 53), "staking": (3, 1928, 1956, 55)}
    require(len(results) == 5, "section count")
    layouts = {}
    for build, (count, last, length, distinct) in expected.items():
        group = [(r, b) for _, (r, b) in sorted(results.items()) if r["build"] == build]
        require(len(group) == count and len({r["input_sha256"] for r, _ in group}) == 1,
                "reader placement count")
        for r, data in group:
            bases, offsets = variants.offsets(r, data)
            require(bases == [0, 900, 972, 1872, last] and len(data) == length
                    and len(set(offsets)) == distinct, "reader layout")
            require([b for _, b, _ in r["refs"]] == [0, 900, 972, last, 1872],
                    "reference order")
            require(layouts.setdefault(build, offsets) == offsets, "local offsets")
            print(r["va"], r["consumer"], r["length"], "bytes of code,", bases,
                  distinct, "destinations, first and last", offsets[0], offsets[-1])
    # Compare like-sized subtables before the type-specific tails.
    for lo, hi in ((0, 900), (900, 972), (972, 1872)):
        a, b = (layout[lo//4:hi//4] for layout in layouts.values())
        diff = sum(x != y for x, y in zip(a, b, strict=True))
        print("Base", lo, "different local destinations", diff, "of", len(a))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--discover", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    tables.BUILDS = ["agent", "staking"]
    tables.SOURCE = (HERE / "linked.bin").relative_to(tables.ROOT).as_posix()
    tables.REPORT = (HERE / "records.json").relative_to(tables.ROOT).as_posix()
    results = tables.compare(args.out, args.discover)
    verify(results, args.out)
    tables.register(results, args.register, family="default-map-switch")
    tables.objdump_check.HERE = HERE
    tables.objdump_check.main()


if __name__ == "__main__":
    main()
