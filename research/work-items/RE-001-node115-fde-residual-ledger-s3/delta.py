#!/usr/bin/env python3
"""Compare snapshot 2 (../RE-001-node115-fde-residual-ledger/summary.json) with snapshot 3 (this packet).

Prints one line per measure and writes delta.json with --write; the default mode compares with the
committed delta.json byte for byte. Standard library only; reads committed files only."""
import json, pathlib, sys
HERE = pathlib.Path(__file__).resolve().parent
S2 = json.loads((HERE.parent / "RE-001-node115-fde-residual-ledger" / "summary.json").read_text(encoding="utf-8"))
S3 = json.loads((HERE / "summary.json").read_text(encoding="utf-8"))


def pair(a, b):
    return {"s2": a, "s3": b, "delta": b - a}


out = {"registry": {"s2": S2["registry"]["commit"], "s3": S3["registry"]["commit"]}}
for k in ("text_fde_extents", "text_fde_extent_bytes", "registry_node115_windows", "registry_aligned_windows",
          "registry_extent_mismatch_windows", "registry_union_bytes",
          "exact_window_first_party_extents", "exact_window_dependency_extents"):
    out[k] = pair(S2[k], S3[k])
out["classes"] = {c: {"extents": pair(S2["classes"].get(c, {}).get("extents", 0), S3["classes"].get(c, {}).get("extents", 0)),
                      "bytes": pair(S2["classes"].get(c, {}).get("bytes", 0), S3["classes"].get(c, {}).get("bytes", 0))}
                  for c in sorted(set(S2["classes"]) | set(S3["classes"]))}
a2, a3 = S2["exact_window_attribution"], S3["exact_window_attribution"]
out["first_party_exact_by_component"] = {
    k.split(":", 1)[1]: {"extents": pair(a2.get(k, {}).get("extents", 0), a3.get(k, {}).get("extents", 0)),
                         "bytes": pair(a2.get(k, {}).get("bytes", 0), a3.get(k, {}).get("bytes", 0))}
    for k in sorted(set(a2) | set(a3)) if k.startswith("first-party:")}
b2 = S2["uncompared"]["same_attribution_neighbours_inference"]
b3 = S3["uncompared"]["same_attribution_neighbours_inference"]
out["bracketed_residual_extents_inference"] = {k: pair(b2.get(k, 0), b3.get(k, 0)) for k in sorted(set(b2) | set(b3))}
blob = (json.dumps(out, indent=1, sort_keys=True) + "\n").encode()
if "--write" in sys.argv:
    (HERE / "delta.json").write_bytes(blob)
elif (HERE / "delta.json").read_bytes() != blob:
    sys.exit("delta.json mismatch")
c = out["classes"]
print("registry", out["registry"]["s2"][:10], "->", out["registry"]["s3"][:10])
for k in ("registry_node115_windows", "registry_union_bytes", "exact_window_first_party_extents", "exact_window_dependency_extents"):
    print(k, out[k]["s2"], "->", out[k]["s3"])
for k, v in c.items():
    print("class", k, v["extents"]["s2"], "->", v["extents"]["s3"], "extents;", v["bytes"]["s2"], "->", v["bytes"]["s3"], "B")
for k, v in out["first_party_exact_by_component"].items():
    print("fp-exact", k, v["extents"]["s2"], "->", v["extents"]["s3"], "extents;", v["bytes"]["s2"], "->", v["bytes"]["s3"], "B")
print("delta.py: OK")
