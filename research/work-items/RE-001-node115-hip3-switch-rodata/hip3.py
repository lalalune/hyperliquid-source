"""Validate full HIP-3 enum tables in the JSON and MessagePack readers."""
import argparse
import re
import struct
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.with_name("RE-001-node115-reader-variant-rodata")))
import variants

tables = variants.tables
require = tables.require


def verify(results, out):
    variants.check_sources(results, out)
    require(set(results) == {0x69757c, 0x75d9a8, 0x7bf5f4}, "table placements")
    model = tables.ROOT / "research/work-items/RE-007-node115-dex-registry-identity-batch-12/harness/l/src/dex.rs"
    fields = model.read_text().split("pub enum MainOrHip3 {", 1)[1].split("Main {", 1)[1].split("}", 1)[0]
    names = {len(name): name for name in re.findall(r"(\w+): ", fields)}
    require(sorted(names) == [18, 26, 27, 28], "Main field lengths")
    node = tables.scan.Node()
    for a, (r, data) in sorted(results.items()):
        bases, local = variants.offsets(r, data)
        if a == 0x75d9a8:
            require("Hip3Schema" in r["symbol"] and r["length"] == 12255
                    and len(local) == 476 and len(set(local)) == 50
                    and bases == [0, 900, 972, 1872], "Hip3Schema layout")
            print(r["consumer"], r["va"], bases, "destinations", len(set(local)),
                  "last eight", local[-8:])
            continue
        require("MainOrHip3" in r["symbol"], "enum type")
        if a == 0x69757c:
            require(r["length"] == 10103 and len(local) == 484 and len(set(local)) == 52
                    and bases == [0, 900, 972, 1872, 1916], "MessagePack tables")
        else:
            require(r["length"] == 6946 and len(local) == 11 and len(set(local)) == 5
                    and bases == [0], "JSON table")
        f = int(r["consumer"], 16)
        guard, table = (0x30ffc23, 1872) if a == 0x69757c else (0x3f8b5ea, 0)
        prefix = node.read(guard, 14)
        require(prefix[:10] == bytes.fromhex("4883c1ee4883f90a0f87"), "length guard")
        fallback = guard + 14 + struct.unpack_from("<i", prefix, 10)[0] - f
        cases = local[table//4:table//4+11]
        require([i for i, x in enumerate(cases, 18) if x != fallback] == sorted(names)
                and len(set(cases)) == 5, "Main length dispatch")
        print(hex(guard), "fallback", fallback, [(names[i], cases[i-18]) for i in sorted(names)])
        print(r["consumer"], r["va"], bases, "destinations", len(set(local)))
        for lo, hi in zip(bases, bases[1:] + [len(data)], strict=True):
            group = local[lo//4:hi//4]
            print(lo, len(group), "entries", len(set(group)), "targets", group[0], group[-1])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--discover", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    tables.BUILDS = ["schema"]
    tables.SOURCE = (HERE / "linked.bin").relative_to(tables.ROOT).as_posix()
    tables.REPORT = (HERE / "records.json").relative_to(tables.ROOT).as_posix()
    results = tables.compare(args.out, args.discover)
    verify(results, args.out)
    tables.register(results, args.register, family="hip3-switch")
    tables.objdump_check.HERE = HERE
    tables.objdump_check.main()


if __name__ == "__main__":
    main()
