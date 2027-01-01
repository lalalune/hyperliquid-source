#!/usr/bin/env python3
"""Union of the three constants scope sources at the committed registry (partial; inference).

1. the 40-FDE CGU inventory plus Chain::fmt of RE-015-node115-constants-gate-closure,
2. every node 115 window whose component is constants,
3. the FDEs of census.json that reference an own anchor (global_constants Location or AwsName table).
STATIC_CONFIG-only consumers are reported apart and not counted as constants scope.
Writes scope.json with --write, else compares byte for byte."""
import importlib.util, json, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location("constants_census", HERE / "census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)


def n(v):
    return int(v, 16) if isinstance(v, str) else v


def main():
    gate = json.loads((ROOT / "research/work-items/RE-015-node115-constants-gate-closure/records.json").read_text())
    cen = json.loads((HERE / "census.json").read_text())
    reg = census.registry()
    by = {}
    for w in reg:
        by.setdefault((w["start"], w["end"]), []).append(w)
    src = {}
    for f in gate["cgu_inventory"]:
        src.setdefault((n(f["start"]), n(f["end"])), set()).add("cgu")
    src.setdefault((0x1778c60, 0x1778cca), set()).add("cgu")
    for w in reg:
        if w["component"] == "constants":
            src.setdefault((w["start"], w["end"]), set()).add("component-window")
    consumers = []
    for r in cen["rows"]:
        k = (n(r["start"]), n(r["end"]))
        if any(not a.startswith("static-config") for a in r["anchors"]):
            src.setdefault(k, set()).add("own-anchor")
        elif k not in src:
            consumers.append(r)
    rows = []
    for (s, e), tags in sorted(src.items()):
        ws = by.get((s, e), [])
        rows.append({"start": hex(s), "end": hex(e), "bytes": e - s, "sources": sorted(tags),
                     "registered_components": sorted({w["component"] for w in ws})})
    def tally(rs):
        return {"extents": len(rs), "bytes": sum(r["bytes"] for r in rs)}
    out = {"scope_union": tally(rows),
           "cgu_only": tally([r for r in rows if r["sources"] == ["cgu"]]),
           "outside_cgu": tally([r for r in rows if "cgu" not in r["sources"]]),
           "registered": tally([r for r in rows if r["registered_components"]]),
           "registered_as_constants": tally([r for r in rows if "constants" in r["registered_components"]]),
           "registered_other_component": [r for r in rows if r["registered_components"] and "constants" not in r["registered_components"]],
           "unregistered": [r for r in rows if not r["registered_components"]],
           "static_config_consumers_outside_scope": tally(consumers),
           "static_config_consumers_registered": tally([r for r in consumers if r["registered"]]),
           "rows": rows}
    blob = (json.dumps(out, indent=1, sort_keys=True) + "\n").encode()
    if "--write" in sys.argv:
        (HERE / "scope.json").write_bytes(blob)
    elif (HERE / "scope.json").read_bytes() != blob:
        sys.exit("scope.json mismatch")
    print(json.dumps({k: v for k, v in out.items() if k != "rows"}, sort_keys=True))


if __name__ == "__main__":
    main()
