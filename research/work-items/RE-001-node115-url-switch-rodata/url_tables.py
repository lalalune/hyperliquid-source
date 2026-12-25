"""Reproduce the URL parser switches and check the two ASCII partitions."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.with_name("RE-001-node115-reader-variant-rodata")))
import variants

tables = variants.tables
require = tables.require
BUILDS = ["url"]
FAMILY = "url-switch"


def verify(results, out):
    variants.check_sources(results, out)
    link = tables.ROOT / "research/work-items/RE-002-node115-url-source-link/linked-comparison.json"
    report = json.loads(link.read_bytes())
    require(report["target_sha256"] == tables.scan.SHA256, "link target")
    hashes = {r["start"]: r["unlinked_sha256"] for r in report["records"]}
    switches = {r["start"]: r for r in report["switches"]}
    require(len(results) == 8 and results.keys() == switches.keys(), "switch inputs")
    offsets = {}
    for a, (r, data) in sorted(results.items()):
        s = switches[a]
        f = int(r["consumer"], 16)
        bases, local = variants.offsets(r, data)
        require(s["va"] == f and r["input_sha256"] == hashes[f]
                and s["sha256"] == tables.digest(data) and len(local) == s["cells"]
                and bases == [0] and r["component"] == "foundation"
                and r["dependency"] == "vendored-crates", "URL consumer or section")
        offsets[a] = local
        print(hex(a), hex(f), r["length"], "LEA", hex(f+r["refs"][0][0]),
              len(local), "cells", len(set(local)), "targets", local[0], local[-1])

    node = tables.scan.Node()
    for address, raw in (
        (0x5d08212, "751c8d42df83f85d0f8749010000"),
        (0x5d0bc65, "83fe7c0f8682000000"),
        (0x5d0bcf0, "89f6486334b14801ceffe6"),
    ):
        code = bytes.fromhex(raw)
        require(node.read(address, len(code)) == code, "ASCII range or dispatch")
    # Dead table slots for alphanumerics still have to match.
    punctuation = b"!$&'()*+,-./:;=?@_~"
    forbidden = b"\x00\t\n\r #/:<>?@[\\]^|"
    for a, low, high, selected, yes, no in (
        (0x9501dc, 33, 126, punctuation, 320, 633),
        (0x95060c, 0, 124, forbidden, 315, 145),
    ):
        actual = offsets[a]
        expect = [yes if c in selected else no for c in range(low, high+1)]
        require(actual == expect, "ASCII partition")
        swapped = actual.copy()
        swapped[0], swapped[1] = swapped[1], swapped[0]
        require(swapped != expect and set(swapped) == set(expect), "swapped local targets")
        print(hex(a), low, high, "selected", selected.hex(), "other", actual.count(no),
              "swapped pair rejected")

    left, right = offsets[0x95037c], offsets[0x95038c]
    require(all(y-x == 8 for x, y in zip(left, right, strict=True))
            and results[0x95037c][1] != results[0x95038c][1], "SchemeType instances")
    print("SchemeType case offsets differ by +8", left, right)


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
