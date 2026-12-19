"""Compare two separately compiled SpotClearinghouse switch layouts in node #115."""
import argparse
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.with_name("RE-001-node115-reader-variant-rodata")))
import variants

tables = variants.tables
require = tables.require


def verify(results, out):
    variants.check_sources(results, out)
    variants.readers.check_siblings(results)
    require(len(results) == 3, "placement count")
    layouts = {}
    symbols = set()
    for _, (r, data) in sorted(results.items()):
        build = r["build"]
        require(r["length"] == {"a": 17315, "c": 17384}[build], "wrong variant")
        require([(i, b) for i, b, _ in r["refs"]] ==
                [(186, 0), (248, 900), (2324, 972), (2384, 1872)], "switch operands")
        bases, local = variants.offsets(r, data)
        require(len(data) == 1932 and len(set(local)) == 57, "layout")
        require(layouts.setdefault(build, local) == local, "variant destinations")
        symbols.add(r["symbol"])
        print(r["consumer"], build, r["va"], bases, "first and last", local[0], local[-1])
    # The original legacy symbol hash depends on the scratch path.
    symbol, = symbols
    require(re.fullmatch(r"_ZN9rmp_serde6decode25Deserializer\$LT\$R\$C\$C\$GT\$9any_inner17h[0-9a-f]{16}E",
                         symbol), "reader symbol")
    for r, _ in results.values():
        r["symbol"] = "rmp_serde::decode::Deserializer<R,C>::any_inner"
    for lo, hi in ((0, 900), (900, 972), (972, 1872), (1872, 1932)):
        a, c = (layouts[k][lo//4:hi//4] for k in ("a", "c"))
        diff = sum(x != y for x, y in zip(a, c, strict=True))
        print("Base", lo, "different local destinations", diff, "of", len(a),
              "distinct targets", len(set(a)), len(set(c)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--discover", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    tables.BUILDS = ["a", "c"]
    tables.SOURCE = (HERE / "linked.bin").relative_to(tables.ROOT).as_posix()
    tables.REPORT = (HERE / "records.json").relative_to(tables.ROOT).as_posix()
    results = tables.compare(args.out, args.discover)
    verify(results, args.out)
    tables.register(results, args.register, family="exchange-map-switch")
    tables.objdump_check.HERE = HERE
    tables.objdump_check.main()


if __name__ == "__main__":
    main()
