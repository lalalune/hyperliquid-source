#!/usr/bin/env python3
"""results.json from the records of sweep.py (records.json) and the window registry.

    python3 report.py [OUT]     # OUT: collect OUT/*.json of sweep.py into records.json first

For each harness: how many functions of node #115 each variant reproduces, how many windows that
the harness's own packet registered, and which functions are lost or new against the committed
settings, with their registry component. Lost and new functions are split by the crate in their
symbol: bodies of core, alloc and std are generics or helpers that several crates of a build can
emit, so they do not show which crate's setting matters. A window counts as reproduced when a
function of the linked image has the same masked body as the whole #115 function at that start."""
import collections
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

V = ("as_is", "unset", "own")
STD = {"core", "alloc", "std", "compiler_builtins"}


def crate(sym):
    if sym.startswith("_ZN"):
        m = re.match(r"_ZN(\d+)", sym)
        x = sym[m.end():m.end() + int(m[1])].lstrip("_").replace("$LT$", "<").replace("$RF$", "&").replace("$u20$", " ").replace("$BP$", "*")
        return re.match(r"[<&* ]*(?:mut |const |dyn )?([A-Za-z0-9_]*)", x)[1] or "?"
    m = re.search(r"Cs[0-9A-Za-z]*_(\d+)_?", sym)
    return sym[m.end():m.end() + int(m[1])] if m else "?"


def registry():
    own, at = collections.defaultdict(set), {}
    for w in byte_progress.load_registry(ROOT)["windows"]:
        if w["target"] == "node115":
            at[w["start"]] = w["component"]
            src = w.get("source") or {}
            for p in {str(w.get("evidence")), str(src.get("path"))}:
                if p.startswith("research/work-items/"):
                    own[p.split("/")[2]].add(w["start"])
    return own, at


def collect(out):
    """Common functions once, then the differences; a failed build keeps its message."""
    doc = {}
    for f in sorted(Path(out).glob("*.json")):
        raw = json.loads(f.read_text())
        if any(raw[v] is None for v in V):
            doc[f.stem] = {"error": raw[next("error_" + v for v in V if raw[v] is None)].replace(str(ROOT), "")[-300:]}
            continue
        doc[f.stem] = {"as_is": sorted(raw["as_is"], key=lambda a: int(a, 16))}
        for v in V[1:]:
            doc[f.stem][v] = {"lost": {a: raw["as_is"][a] for a in sorted(set(raw["as_is"]) - set(raw[v]))},
                              "new": {a: raw[v][a] for a in sorted(set(raw[v]) - set(raw["as_is"]))}}
    (HERE / "records.json").write_text(json.dumps(doc, separators=(",", ":"), sort_keys=True) + "\n")


def results():
    harness, (own, at) = json.loads((HERE / "harnesses.json").read_text()), registry()
    raw, doc = json.loads((HERE / "records.json").read_text()), {}
    for n, h in harness.items():
        if n not in raw or "error" in raw[n]:
            doc[n] = {"not_built": raw.get(n, {}).get("error", "not tried")}
            continue
        x, mine = {int(a, 16) for a in raw[n]["as_is"]}, own[h["dir"].split("/")[2]]
        doc[n] = {"functions": len(x), "own_windows": len(mine), "own_reproduced": len(mine & x)}
        for v in V[1:]:
            d = {k: {int(a, 16): s for a, s in raw[n][v][k].items()} for k in ("lost", "new")}
            row = {"own_lost": [hex(a) for a in sorted(mine & set(d["lost"]))], "own_new": [hex(a) for a in sorted(mine & set(d["new"]))],
                   "new_unregistered": [hex(a) for a in sorted(d["new"]) if a not in at]}
            for k in d:
                row[k] = len(d[k])
                c = collections.Counter(crate(s) for s in d[k].values())
                row[k + "_std"] = sum(z for y, z in c.items() if y in STD)
                row[k + "_by_crate"] = {y: z for y, z in sorted(c.items()) if y not in STD}
            doc[n][v] = row
    return doc


def table(doc):
    for n, r in doc.items():
        if "not_built" in r:
            print(f"{n:46s} not built")
            continue
        print(f"{n:46s} {r['functions']:5d}, own {r['own_reproduced']:3d} of {r['own_windows']:3d}", end="")
        for v in V[1:]:
            q = r[v]
            print(f" | {v}: -{q['lost']}({q['lost_std']} std) +{q['new']}({q['new_std']} std), own -{len(q['own_lost'])} +{len(q['own_new'])}, open {len(q['new_unregistered'])}", end="")
        print()


if __name__ == "__main__":
    if sys.argv[1:]:
        collect(sys.argv[1])
    found = results()
    table(found)
    (HERE / "results.json").write_text(json.dumps(found, indent=1) + "\n")
