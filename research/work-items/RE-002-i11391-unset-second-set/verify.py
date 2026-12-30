#!/usr/bin/env python3
"""Recompute results.json from builds.json and node #115, run the controls, check code.json and
the manifest.

    python3 verify.py [NAME=ROOT ...]    # ROOT: fresh build.sh roots that must give the same record"""
import hashlib
import itertools
import json
import sys

import compare as K

C, R, HERE = K.C, K.R, K.HERE
# Single changes to `fit` and the crate that must notice them.
CHANGED = {"c1": ("clap", "h2"), "c2": ("clap", "h2", "log4rs", "k256"), "c3": ("clap", "log4rs"), "c4": ("log4rs",)}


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
    C.table(doc)
    bad = {n: {c: v["misplaced"] for c, v in x["crates"].items()} for n, x in doc.items()}
    for n, x in doc.items():
        need((x["flags"][1] > 0) == n.endswith("16"), f"{n}: flags")  # tracing16 and core16: one call
    need({c: v for c, v in bad["fit"].items() if v} == {"h2": 1, "sysinfo": 1}, "fit")
    need(all(bad["fit16"][c] for c in ("k256", "crossbeam_epoch", "blake3")), "fit16 fits")
    for n, crates in CHANGED.items():
        need(all(bad[n][c] > bad["fit"][c] + 5 for c in crates), f"{n}: change not seen")
    for c in R.WINDOWS:
        q = [x for _, x in R.pairs(have[c], raw["fit"]["bodies"][c])]
        us = sorted({u for u, _ in q})
        ex = [R.misplaced(exchange(q, a, b)) for a, b in itertools.combinations(us, 2)]
        need(sum(x > bad["fit"][c] for x in ex) >= 0.9 * len(ex), f"{c}: exchange not seen")
        print(f"control {c}: two units exchanged gives {min(ex)} to {max(ex)}, best of 200 shuffles {doc['fit']['crates'][c]['best_of_200_shuffles']}")
    code = json.loads((HERE / "code.json").read_text())
    for n, x in code.items():
        print(f"code {n}: {x['functions']} functions of #115, {x['bytes']} bytes, {x['lost']} lost, {x['new']} new")
    need(code["fit16"]["lost"] > 100 > 10 > code["fit16"]["new"], "code.json")
    for name, root in (a.split("=", 1) for a in argv):
        need(C.record(root, have) == raw[name], f"{name}: rebuilt record differs")
        print(f"rebuilt {name}: same record")
    assert sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (HERE / "MANIFEST.sha256").read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")) == ['README.md', 'build.sh', 'builds.json', 'code.json', 'code.py', 'compare.py', 'harness-k256-0.13.3/Cargo.lock', 'harness-k256-0.13.3/Cargo.toml', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'results.json', 'verify.py']
    for line in (HERE / "MANIFEST.sha256").read_text().splitlines():
        digest, name = line.split("  ", 1)
        need(hashlib.sha256((HERE / name).read_bytes()).hexdigest() == digest, name)
    print("MANIFEST.sha256 OK")


if __name__ == "__main__":
    main(sys.argv[1:])
