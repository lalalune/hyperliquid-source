#!/usr/bin/env python3
"""Recompute results.json from records.json and node #115, run the controls, check the manifest.

    python3 verify.py [NAME=ROOT ...]    # ROOT: fresh build.sh roots that must give the same record

v0 names hold a hash for every crate, and #115 would have other hashes than the harness. The
control draws new hashes for all crates outside the standard library and counts again."""
import hashlib
import json
import random
import re
import string
import sys

import measure as M

HERE, R = M.HERE, M.R
HASH = re.compile(r"Cs([0-9A-Za-z]+)_(\d+)_?([a-z_][a-z_0-9]*)")
STD = ("core", "alloc", "std")


def need(ok, text):
    if not ok:
        sys.exit("FAILED: " + text)


def rehash(order, rng):
    new = {}

    def sub(m):
        name = m[3][:int(m[2])]
        if name in STD:
            return m[0]
        if m[1] not in new:
            new[m[1]] = "".join(rng.choice(string.ascii_letters + string.digits) for _ in m[1])
        return m[0].replace(m[1], new[m[1]], 1)
    return {c: {h: [u, HASH.sub(sub, s)] for h, (u, s) in m.items()} for c, m in order.items()}


def total(order, node):
    return sum(R.misplaced([x for _, x in R.pairs(node.window[c], order[c])]) for c in R.WINDOWS)


def main(argv):
    node, raw = M.Node(), json.loads((HERE / "records.json").read_text())
    doc = M.results(raw, node)
    need(json.loads(json.dumps(doc)) == json.loads((HERE / "results.json").read_text()), "results.json differs")
    M.table(doc)
    need(raw["again"] == raw["base"], "two equal builds differ")
    need(all(x["own"][0] <= 2 for x in doc.values()), "a build does not follow the predicted order itself")
    need(doc["base"]["order_all"][0] <= 1, "base")
    for n in ("v0", "tokio_unstable", "link_dead_code"):
        need(doc[n]["order_all"][0] > 60, f"{n}: order")
    for n in ("no_redzone", "unwind_tables_no", "tokio_unstable", "link_dead_code"):
        need(doc[n]["code"]["lost"] > 0, f"{n}: code")
    rng = random.Random(1)
    seen = [total(rehash(raw["v0"]["order"], rng), node) for _ in range(200)]
    print(f"control v0: 200 draws of other crate hashes misplace {min(seen)} to {max(seen)} pairs")
    need(min(seen) > 60, "v0 fits with other hashes")
    for name, root in (a.split("=", 1) for a in argv):
        need(json.loads(json.dumps(M.record(root, node))) == raw[name], f"{name}: rebuilt record differs")
        print(f"rebuilt {name}: same record")
    assert sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (HERE / "MANIFEST.sha256").read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")) == ['README.md', 'build.sh', 'measure.py', 'records.json', 'results.json', 'verify.py']
    for line in (HERE / "MANIFEST.sha256").read_text().splitlines():
        digest, name = line.split("  ", 1)
        need(hashlib.sha256((HERE / name).read_bytes()).hexdigest() == digest, name)
    print("MANIFEST.sha256 OK")


if __name__ == "__main__":
    main(sys.argv[1:])
