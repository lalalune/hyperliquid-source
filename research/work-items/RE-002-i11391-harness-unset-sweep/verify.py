#!/usr/bin/env python3
"""Check records.json against node #115, recompute the comparison, test the claims of README.md.

    python3 verify.py [OUT]    # OUT: out/ of a new sweep.py run that must give the same records"""
import collections
import hashlib
import json
import sys
import tempfile
from pathlib import Path

import report as P
import sweep as S

HERE, R = P.HERE, S.R


def need(ok, text):
    if not ok:
        sys.exit("FAILED: " + text)


def closed(sets, node, classes):
    """A set of #115 functions found by masked body holds all functions with that body, or none."""
    return all(0x0 < a and a in node and classes[node[a]] <= s for s in sets for a in s)


def main(argv):
    raw = json.loads((HERE / "records.json").read_text())
    b = R.O.C.load()
    node = R.digests(b, [(a, z) for a, z in R.O.functions(b) if z >= R.MIN_BYTES])
    classes = collections.defaultdict(set)
    for a, h in node.items():
        classes[h].add(a)
    n = 0
    for name, r in raw.items():
        if "error" in r:
            continue
        x = {int(a, 16) for a in r["as_is"]}
        sets = [x] + [x - {int(a, 16) for a in r[v]["lost"]} | {int(a, 16) for a in r[v]["new"]} for v in P.V[1:]]
        need(all({int(a, 16) for a in r[v]["lost"]} <= x and not {int(a, 16) for a in r[v]["new"]} & x for v in P.V[1:]), name)
        need(closed(sets, node, classes), f"{name}: not a set of whole classes")
        n += 1
    need(not closed([sets[0] - {min(a for a in sets[0] if len(classes[node[a]]) > 1)}], node, classes), "control: a removed function was not seen")
    print(f"{n} harnesses, every set holds whole classes of equal bodies of #115; control rejected")
    doc = P.results()
    P.table(doc)
    built = {k: v for k, v in doc.items() if "not_built" not in v}
    need(not any(r["own"]["own_lost"] for r in built.values()), "a committed window is lost with `own`")
    lost = sorted(k for k, r in built.items() if r["unset"]["own_lost"])
    need(lost, "no harness needs its own count")
    print("committed windows lost when the harness crate has no count either:", {k: built[k]["unset"]["own_lost"] for k in lost})
    total = {k: collections.Counter() for k in ("lost", "new")}
    for r in built.values():
        for k in total:
            total[k].update(r["own"][k + "_by_crate"].keys())
    print("published crates, harnesses in which `own` loses or gains their functions:", {k: dict(v.most_common()) for k, v in total.items()})
    if argv:
        with tempfile.TemporaryDirectory() as t:
            home, P.HERE = P.HERE, Path(t)
            P.collect(argv[0])
            P.HERE = home
            again = json.loads((Path(t) / "records.json").read_text())
        for k in again:
            need("error" in again[k] or again[k] == raw[k], f"{k}: new records differ")
        print("same records for", len(again), "harnesses")
    assert sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (HERE / "MANIFEST.sha256").read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")) == ['README.md', 'harnesses.json', 'records.json', 'report.py', 'results.json', 'sweep.py', 'verify.py']
    for line in (HERE / "MANIFEST.sha256").read_text().splitlines():
        digest, name = line.split("  ", 1)
        need(hashlib.sha256((HERE / name).read_bytes()).hexdigest() == digest, name)
    print("MANIFEST.sha256 OK")


if __name__ == "__main__":
    main(sys.argv[1:])
