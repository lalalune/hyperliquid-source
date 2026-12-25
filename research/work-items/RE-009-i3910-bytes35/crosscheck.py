#!/usr/bin/env python3
"""Check the overlaps with the later Storage packets. Run after verify.py."""
import csv
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
WORK = Path("research/work-items")
VT = WORK / "RE-009-i3910-bytes-vtables"
STATIC = WORK / "RE-009-i3910-static41"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def require(ok, where):
    if not ok:
        raise ValueError(where)


def check(r, calls, methods, comparison):
    require(r["target_sha256"] == comparison["target_sha256"] == TARGET, "digest")
    pcs = {(s["start"], s["pc"], s["mechanism"], s["operands"]) for s in r["sites"]}
    ledger = {(s["start"], s["pc"], s["method"], s["dispatch"]) for s in calls
              if s["lane"] == "dependency" and s["conditional_set"] == "drop"}
    require(len(r["sites"]) == len(pcs) == 92 and len(calls) == 102 and ledger == pcs,
            "dependency drop PC mismatch")
    t = r["transitions"]
    require(len(t) == 60 and t.keys() == methods["tables"].keys(), "table census")
    family = {"promotable_odd": "promotable", "promotable_even": "promotable",
              "frozen_mut": "mutable"}
    for a, row in t.items():
        old = methods["tables"][a]
        require(family.get(row["kind"], row["kind"]) == old["family"]
                and row["clone"] == old["methods"][0]["pc"]
                and row["drop"] == old["methods"][4]["pc"]
                and row["result"] == old["clone_returns"], "method mismatch")
    for key, expect in [("drop", {s["drop"] for s in t.values()}),
                        ("clone", {s["clone"] for s in t.values()}),
                        ("result", {t[s["result"]]["drop"] for s in t.values()})]:
        require(set(methods["sets"][key]) == expect, key)
    static = {a for a in t if t[a]["kind"] == "static"}
    copies = comparison["universe"]
    require(len(static) == 56 and len(copies) == 55 and
            {hex(s["inverse"]) for s in copies} == static - {"0x6403fc0"}, "static population")
    hashes = {}
    for item in copies:
        a = hex(item["inverse"])
        slots = methods["tables"][a]["methods"]
        require([int(s["pc"], 16) for s in slots] == item["observed_callbacks"] and
                item["clone"] == item["observed_callbacks"][0], "static table")
        code = bytes.fromhex(item["generated"])
        require(len(code) == 30 and hashlib.sha256(code).hexdigest()
                == slots[0]["sha256"] == item["sha256"], "static clone")
        hashes[item["clone"]] = item["sha256"]
    rows = comparison["records"]
    require(len(rows) == len({s["start"] for s in rows}) == 46 and
            all(s["after"]["raw_equal"] and s["target_body_sha256"] == hashes[s["start"]]
                for s in rows), "earlier partial population")


def main():
    r = json.loads((HERE / "records.json").read_bytes())
    methods = json.loads((VT / "methods.json").read_bytes())
    comparison = json.loads((STATIC / "comparison.json").read_bytes())
    with (VT / "calls.tsv").open() as handle:
        calls = list(csv.DictReader(handle, delimiter="\t"))
    check(r, calls, methods, comparison)
    print(f"PASS node #115 SHA-256 {TARGET}")
    print("92/92 dependency sites also in 102-site bytes-vtables set")
    print("60/60 tables and transitions agree, 58 clone-result drops")
    print("56 static = canonical + 55 static41 copies, including 46 later placements")
    for label, obj, field, mutation in [
            ("different receiver", r["sites"][0], "pc", "0x0"),
            ("original as returned clone", r["transitions"]["0x64040c0"], "result", "0x64040c0"),
            ("canonical as extra copy", comparison["universe"][0], "inverse", 0x6403fc0),
            ("modified clone", comparison["universe"][0], "generated", "90" * 30)]:
        before = obj[field]
        obj[field] = mutation
        try:
            check(r, calls, methods, comparison)
        except ValueError as e:
            print(f"REJECT {label} ({e})")
        else:
            raise ValueError("negative control accepted " + label)
        finally:
            obj[field] = before
    check(r, calls, methods, comparison)
    print("PASS overlap only, no new unconditional calls or copied-function credit")


if __name__ == "__main__":
    main()
