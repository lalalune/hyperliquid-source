#!/usr/bin/env python3
"""Read only the stored compiler evidence and the pinned node as data."""
import argparse
from copy import deepcopy
import json
from pathlib import Path

from extract import FORWARD, NEW, PARENT, TARGET, digest, refs, require, spans, verify
from evidence import children, direct, linked
from place import compare

HERE = Path(__file__).resolve().parent


def read(name, folder=HERE):
    return json.loads((folder/(name+".json")).read_text(encoding="utf-8"))


def reject(test, *args):
    try:
        test(*args)
    except (ValueError, AssertionError):
        return
    raise ValueError("negative control accepted")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--record", action="store_true")
    args = parser.parse_args()
    target = refs.Target()
    require(digest(target.elf.data) == TARGET, "wrong node")
    print("Linux x86-64 node #115", TARGET)
    obj, lld = read("compiler"), read("links")
    linked(obj, lld)
    wrong = deepcopy(lld)
    drop, = [e for e in wrong["links"] if e["offset"] == 388]
    print("inspection link", lld["sha256"], "route", lld["start"], "cleanup", drop["final"])
    drop["final"], = set(drop["copies"]) - {drop["final"]}
    reject(linked, obj, wrong)
    # Operand proposals exist before the original 406-byte window is compared.
    trial = compare(target, obj, read("proposals"))
    print("two masked passes, 7 windows, 4901 bytes, 115 fields")
    print("raw", trial["original_equal"], "fixed", trial["fixed"], "placed", len(trial["placed"])//2)
    print("rejected", trial["alternatives"], "alternatives plus", trial["extra"], "other FDEs,", trial["byte_mutations"], "mutations and wrong local copy")
    before = read("records", PARENT)
    require(spans == {int(r["start"], 16): (r["bytes"], [f["offset"] for f in r["fields"]])
                      for r in before}, "mask scope")
    prior, = [r for r in before if int(r["start"], 16) == FORWARD]
    row, = read("records")
    for record, failures in zip([prior, *read("controls"), row], [(20, 20, 469), (616,), (696,), (479,), ()], strict=True):
        verify.check(target, record)
        require(record["start"] == row["start"] == hex(FORWARD) and
                record["sha256"] == row["sha256"] and
                [e["offset"] for e in record["fields"]] == spans[FORWARD][1], "common caller")
        bad = [e for e in record["fields"] if e["class"] not in refs.SAME]
        require(tuple(e["compiled"]["size"] for e in bad) == failures and
                tuple(e["offset"] for e in bad) == NEW[len(NEW)-len(failures):], "misses")
        print(record["harness"], 11-len(bad), "of 11, remaining lengths", list(failures))
    direct(target, obj, row)
    for j in range(len(row["fields"])):
        bad = deepcopy(row)
        bad["fields"][j]["to"] = "0x0"
        reject(verify.check, target, bad)
        bad = deepcopy(row)
        bad["fields"][j]["offset"] += 1
        reject(verify.check, target, bad)
    print("11 wrong destinations and 11 shifted fields rejected")
    detail = children(target, obj, row)
    for off, entry in detail.items():
        print("nested", off, entry["start"], entry["counts"])
    for key, record in (("comparison", trial), ("children", detail)):
        raw = json.dumps(record, indent=2, sort_keys=True)+"\n"
        path = HERE/(key+".json")
        if args.record:
            path.write_text(raw, encoding="utf-8")
        require(raw == path.read_text(encoding="utf-8"), "changed " + key)
        print(key, digest(raw.encode()))
    print("PASS one forwarder, 9 direct code comparisons and 2 imports")


if __name__ == "__main__":
    main()
