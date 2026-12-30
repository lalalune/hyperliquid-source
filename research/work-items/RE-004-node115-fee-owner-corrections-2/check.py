"""Re-derive the owner of four node 115 windows that only fees code reaches.

Every fact is read from the captured ELF with the RE-004 fees owner inventory scanner.
Nothing is executed and no external tool is used.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
INVENTORY = HERE.parent / "RE-004-node115-fees-owner-inventory"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FEE_STRUCTS = ("VipFees", "FeeSchedule", "FeeTrial")
WINDOWS = (  # start, previous component, evidence rule, argument
    (0x2766800, "exchange", "type", "FeeRateMapSerde"),
    (0x36a54a0, "exchange", "type", "FeeRateMapSerde"),
    (0x54979e0, "exchange", "type", "FeeRateMapSerde"),
    (0x2830170, "abci", "key", ("extra_destination_fractions", 0x2765730)),
)


def load_inventory():
    spec = importlib.util.spec_from_file_location("fees_owner_inventory", INVENTORY / "inventory.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def analyse(inv, img):
    evidence = inv.direct_evidence(img)
    seeds = json.loads((INVENTORY / "seeds.json").read_text(encoding="utf-8"))
    inv.load_seeds(img, seeds)
    roots = {int(r["start"], 16): r for r in seeds["field_roots"]}
    rows = []
    for start, before, rule, arg in WINDOWS:
        callers = sorted(img.callers(start))
        row = {"start": hex(start), "bytes": img.ends[start] - start, "previous_component": before,
               "owner": "fees", "rule": rule, "direct": sorted(evidence.get(start, [])),
               "callers": [{"start": hex(c), "direct": sorted(evidence.get(c, []))} for c in callers]}
        if rule == "key":
            texts = inv.lea_text(img, start, img.ends[start], 40)
            row["own_key"] = arg[0] if any(t.startswith(arg[0].encode()) for t in texts) else None
            texts = inv.lea_text(img, arg[1], img.ends[arg[1]], 40)
            row["caller_loads_key"] = any(arg[0].encode() in t for t in texts)
        if rule == "root":
            root = roots.get(start)
            row["root"] = root and {"parent": root["parent"], "call": root["call"], "key": root["key"]}
        rows.append(row)
    return {"target_sha256": SHA, "windows": rows}


def validate(result):
    """Raise if the recorded facts do not tie each window to fees."""
    spec = {hex(w[0]): w for w in WINDOWS}
    for row in result["windows"]:
        start, _, rule, arg = spec[row["start"]]
        callers = [c["start"] for c in row["callers"]]
        if rule == "type":
            if "expecting tuple struct " + arg not in row["direct"]:
                raise ValueError(row["start"] + ": type name not loaded")
            named = {s for c in row["callers"] for d in c["direct"] for s in FEE_STRUCTS
                     if d.startswith("struct %s with " % s)}
            if named != set(FEE_STRUCTS):
                raise ValueError(row["start"] + ": callers do not decode the fees structs")
        elif rule == "key":
            if row["own_key"] != arg[0] or not row["caller_loads_key"] or callers != [hex(arg[1])]:
                raise ValueError(row["start"] + ": not the field writer of its only caller")
        else:
            root = row["root"]
            if not root or root["key"] != arg or callers != [root["parent"]]:
                raise ValueError(row["start"] + ": not reached only through the fees key")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--write", action="store_true")
    args = p.parse_args()
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA:
        raise SystemExit("target digest mismatch")
    inv = load_inventory()
    result = analyse(inv, inv.Image(data))
    for row in result["windows"]:
        print(row["start"], row["bytes"], row["previous_component"], "->", row["owner"], row["rule"],
              "direct", row["direct"], "callers", [(c["start"], c["direct"][:1]) for c in row["callers"]],
              "root", row.get("root"), "key", row.get("own_key"))
    validate(result)
    path = HERE / "records.json"
    text = json.dumps(result, indent=1) + "\n"
    if args.write:
        path.write_text(text, encoding="utf-8")
    elif path.read_text(encoding="utf-8") != text:
        raise SystemExit("records.json differs")
    print("owners supported:", len(result["windows"]))


if __name__ == "__main__":
    main()
