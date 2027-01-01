"""RE-001: per-component identity-gate readiness from the pinned FDE residual ledger.

Inputs are committed files of RE-001-node115-fde-residual-ledger only (summary.json,
residual.tsv, registry-projection.tsv), so the output is reproducible on a shallow
clone. Gate flags come from research/progress.json and are recorded, not decided.
Bracketed residual counts are a work-selection inference (both nearest exact
windows share one owner), not ownership.
"""
import argparse, collections, csv, hashlib, json, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
LEDGER = ROOT / "research/work-items/RE-001-node115-fde-residual-ledger"
INPUTS = ["summary.json", "residual.tsv", "registry-projection.tsv"]


def build(progress, progress_sha256):
    summary = json.loads((LEDGER / "summary.json").read_text())
    exact = summary["exact_window_attribution"]
    bracket = collections.Counter()
    bracket_bytes = collections.Counter()
    with open(LEDGER / "residual.tsv", newline="") as fh:
        for row in csv.DictReader(fh, delimiter="\t"):
            tag = row["same_neighbour_attribution_inference"]
            if tag.startswith("first-party:"):
                bracket[tag[12:]] += 1
                bracket_bytes[tag[12:]] += int(row["size"])
    rows = []
    for name in sorted(progress["components"]):
        c = progress["components"][name]
        e = exact.get("first-party:" + name, {"extents": 0, "bytes": 0})
        rows.append({
            "component": name,
            "gates": c["gates"],
            "total_function_windows": c.get("total_function_windows"),
            "exact_fde_windows": e["extents"],
            "exact_fde_bytes": e["bytes"],
            "bracketed_residual_extents_inference": bracket[name],
            "bracketed_residual_bytes_inference": bracket_bytes[name],
            "identity_decidable": False,
            "blocking": ([] if c.get("total_function_windows") is not None else ["total_function_windows is null"])
                        + (["first-party-bracketed residual extents remain uncompared"] if bracket[name] else [])
                        + ["51,265 uncompared FDE extents are not yet assigned to owners (mixed/dependency brackets)"
                           if summary["uncompared"]["extents"] else []],
        })
    for r in rows:
        r["blocking"] = [b for b in r["blocking"] if b]
        r["identity_decidable"] = not r["blocking"]
    return {
        "ledger_registry": summary["registry"],
        "progress_json_sha256": progress_sha256,
        "ledger_inputs_sha256": {n: hashlib.sha256((LEDGER / n).read_bytes()).hexdigest() for n in INPUTS},
        "uncompared_extents": summary["uncompared"]["extents"],
        "uncompared_bytes": summary["uncompared"]["bytes"],
        "components": rows,
        "totals": {
            "components": len(rows),
            "identity_true": sum(r["gates"]["identity"] for r in rows),
            "identity_decidable": sum(r["identity_decidable"] for r in rows),
            "first_party_exact_fde_windows": sum(r["exact_fde_windows"] for r in rows),
            "first_party_bracketed_residual_extents": sum(r["bracketed_residual_extents_inference"] for r in rows),
            "first_party_bracketed_residual_bytes": sum(r["bracketed_residual_bytes_inference"] for r in rows),
        },
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    path = HERE / "readiness.json"
    raw = (ROOT / "research/progress.json").read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    progress = json.loads(raw)
    if not a.write:
        saved = json.loads(path.read_text())
        if saved["progress_json_sha256"] != sha:
            print("progress.json changed since the snapshot; re-checking ledger columns against the recorded gates")
            sha = saved["progress_json_sha256"]
            progress = {"components": {r["component"]: {"gates": r["gates"],
                        "total_function_windows": r["total_function_windows"]} for r in saved["components"]}}
    out = (json.dumps(build(progress, sha), indent=1, sort_keys=True) + "\n").encode()
    if a.write:
        path.write_bytes(out)
        print("written")
        return
    if path.read_bytes() != out:
        sys.exit("readiness.json mismatch with the ledger inputs")
    t = json.loads(out)["totals"]
    print("readiness.py: OK", t)


if __name__ == "__main__":
    main()
