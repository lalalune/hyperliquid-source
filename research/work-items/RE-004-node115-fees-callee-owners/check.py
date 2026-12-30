"""Owner of every uncompared function that the fees mapped inventory calls (issue 3913).

Reads the 270 fees FDEs of RE-004-node115-fees-mapped-inventory/inventory.tsv, scans their
direct E8 calls in the captured ELF exactly as that packet does, drops callees that are in the
inventory or registered as node115 windows, and joins each remaining callee with the owner
table RE-001-node115-function-owners/owners.tsv.gz. Nothing is executed.
"""
import argparse
import collections
import csv
import gzip
import hashlib
import importlib.util
import io
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
INVENTORY = ROOT / "research/work-items/RE-004-node115-fees-mapped-inventory"
OWNERS = ROOT / "research/work-items/RE-001-node115-function-owners/owners.tsv.gz"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def owners():
    raw = OWNERS.read_bytes()
    if raw.startswith(b"version https://git-lfs"):
        raise SystemExit("owners.tsv.gz is a Git LFS pointer: run git lfs pull")
    rows = csv.DictReader(io.StringIO(gzip.decompress(raw).decode()), delimiter="\t")
    return {int(r["start_va"], 16): r for r in rows}


def derive():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA:
        raise SystemExit("target digest mismatch")
    inv = load_module("fees_mapped_inventory_115", INVENTORY / "verify.py")
    own = inv._load_ownership()
    image = own.Image(data)
    fde_map = dict(own.load_fdes(data))
    union = [int(r["start_va"], 16) for r in csv.DictReader(
        (INVENTORY / "inventory.tsv").read_text(encoding="utf-8").splitlines(), delimiter="\t")]
    union_set = set(union)
    registered = {w["start"] for w in byte_progress.load_registry(ROOT)["windows"]
                  if w["target"] == "node115"}
    callers = collections.defaultdict(set)
    for va in union:
        for callee in inv._scan_e8_calls(image, va, fde_map[va], set(fde_map)):
            if callee not in union_set and callee not in registered:
                callers[callee].add(va)
    table = owners()
    rows = []
    for callee in sorted(callers):
        o = table.get(callee, {})
        rows.append({"start": hex(callee), "bytes": fde_map[callee] - callee,
                     "fees_callers": [hex(c) for c in sorted(callers[callee])],
                     "class": o.get("class", "missing"), "owner": o.get("owner", ""),
                     "rule": o.get("rule", ""), "evidence": o.get("evidence", "")})
    summary = collections.Counter((r["class"], r["owner"] or "-") for r in rows)
    return {"target_sha256": SHA, "inventory_fdes": len(union), "callees": len(rows),
            "callee_bytes": sum(r["bytes"] for r in rows),
            "by_owner": [[c, o, n] for (c, o), n in sorted(summary.items())], "rows": rows}


def validate(result):
    if result["inventory_fdes"] != 270:
        raise ValueError("inventory size changed")
    if result["callees"] != len(result["rows"]) or sum(n for _, _, n in result["by_owner"]) != len(result["rows"]):
        raise ValueError("counts disagree")
    for row in result["rows"]:
        if not row["fees_callers"] or row["class"] not in ("proved", "lead", "unknown"):
            raise ValueError(row["start"] + ": no caller or no owner row")
        if row["class"] != "unknown" and not row["owner"]:
            raise ValueError(row["start"] + ": owner missing")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--write", action="store_true")
    args = p.parse_args()
    result = derive()
    validate(result)
    print("inventory FDEs", result["inventory_fdes"], "uncompared callees", result["callees"],
          "bytes", result["callee_bytes"])
    for c, o, n in result["by_owner"]:
        print(" ", c, o, n)
    for r in result["rows"]:
        print(r["start"], r["bytes"], r["class"], r["owner"] or "-", r["rule"], "callers", ",".join(r["fees_callers"]))
    text = json.dumps(result, indent=1) + "\n"
    path = HERE / "records.json"
    if args.write:
        path.write_text(text, encoding="utf-8")
    elif not path.exists() or path.read_text(encoding="utf-8") != text:
        raise SystemExit("records.json differs (the registry may have grown: rerun with --write)")


if __name__ == "__main__":
    main()
