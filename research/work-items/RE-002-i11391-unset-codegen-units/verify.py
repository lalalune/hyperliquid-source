#!/usr/bin/env python3
"""Recompute results.json from builds.json and node #115, run the controls, check the manifest.

    python3 verify.py [NAME=ROOT ...]    # ROOT: fresh build.sh roots that must give the same record"""
import hashlib
import itertools
import json
import sys

import compare as C

R, HERE = C.R, C.HERE
FIRST = ("tokio", "chrono", "serde_json", "url", "http", "bytes", "rust_decimal", "rayon_core")
LATER = ("memchr", "idna", "parking_lot", "parking_lot_core", "rand_chacha")


def need(ok, text):
    if not ok:
        sys.exit("FAILED: " + text)


def exchange(q, a, b):
    """The pairs with the positions of two units exchanged in #115."""
    m = {a: b, b: a}
    return sorted(q, key=lambda x: (m.get(x[0], x[0]), x[1]))


def main(argv):
    have, raw = R.node(R.O.C.load()), json.loads((HERE / "builds.json").read_text())
    doc = C.results(have, dict(sorted(raw.items())))
    need(doc == json.loads((HERE / "results.json").read_text()), "results.json differs")
    bad = {n: {c: v["misplaced"] for c, v in x["crates"].items() if v["misplaced"]} for n, x in doc.items()}
    for n, x in doc.items():
        need(x["flags"][1] == 0 or n.startswith("u") and n[1:].isdigit(), f"{n}: count set")
        need((x["flags"][1] > 0) == n[1:].isdigit(), f"{n}: flags")
    need(not any(bad["unset"].get(c) for c in FIRST + LATER), "unset: misplaced pairs")
    for n in (n for n in doc if n[1:].isdigit()):
        need(sum(c in FIRST for c in bad[n]) >= 3, f"{n} fits")
        print(f"{n}: misplaced in", bad[n])
    for n in (n for n in doc if not n[1:].isdigit()):
        print(f"{n}, count unset: misplaced in", bad[n] or "no crate")
    for c in FIRST:
        q = [x for _, x in R.pairs(have[c], raw["unset"]["bodies"][c])]
        us = sorted({u for u, _ in q})
        ex = [R.misplaced(exchange(q, a, b)) for a, b in itertools.combinations(us, 2)]
        need(all(ex), f"{c}: exchange not seen")
        need(doc["unset"]["crates"][c]["best_of_200_shuffles"] > 2, f"{c}: shuffle")
        print(f"control {c}: two units exchanged gives {min(ex)} to {max(ex)}, best of 200 shuffles {doc['unset']['crates'][c]['best_of_200_shuffles']}")
    rq = json.loads((HERE / "requests.json").read_text())
    print("requests harness, records of 250 and #115 FDEs:", {u: (rq[u]["records_reproduced"], rq[u]["fdes_matched"]) for u in ("16", "unset")},
          "only unset", sum(rq["only_unset"].values()), "only 16", sum(rq["only_16"].values()))
    for name, root in (a.split("=", 1) for a in argv):
        need(C.record(root, have) == raw[name], f"{name}: rebuilt record differs")
        print(f"rebuilt {name}: same record")
    assert sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (HERE / "MANIFEST.sha256").read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")) == ['README.md', 'build.sh', 'builds.json', 'compare.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'requests.json', 'requests.py', 'requests.sh', 'results.json', 'verify.py']
    for line in (HERE / "MANIFEST.sha256").read_text().splitlines():
        digest, name = line.split("  ", 1)
        need(hashlib.sha256((HERE / name).read_bytes()).hexdigest() == digest, name)
    print("MANIFEST.sha256 OK")


if __name__ == "__main__":
    main(sys.argv[1:])
