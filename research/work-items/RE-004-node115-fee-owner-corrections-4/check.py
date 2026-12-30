"""Re-derive the owner of eight node 115 windows that only fees code reaches.

Every fact is read from the captured ELF with the RE-004 fees owner inventory scanner
and from the committed byte-window registry. Nothing is executed.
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
TRACKER_KEYS = (b"fee_schedule", b"user_states", b"referrer_states", b"trials_disabled")
WINDOWS = (  # start, previous component, evidence rule, argument
    (0x27667a0, "exchange", "type", "FeeRateMapSerde"),
    (0x36a5440, "exchange", "type", "FeeRateMapSerde"),
    (0x5497a80, "exchange", "type", "FeeRateMapSerde"),
    (0x5674390, "abci", "key", ("extra_destination_fractions", 0x56795d0)),
    (0x2766d10, "exchange", "chain", ("t", 0x28b7cf0)),
    (0x5197c10, "exchange", "chain", ("t", 0x56795d0)),
)


def load_inventory():
    spec = importlib.util.spec_from_file_location("fees_owner_inventory", INVENTORY / "inventory.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def texts(inv, img, start):
    return inv.lea_text(img, start, img.ends[start], 40)


def tracker_keys(inv, img, start):
    blob = b" ".join(texts(inv, img, start))
    return [k.decode() for k in TRACKER_KEYS if k in blob]


def analyse(inv, img):
    evidence = inv.direct_evidence(img)
    rows = []
    for start, before, rule, arg in WINDOWS:
        callers = sorted(img.callers(start))
        own = texts(inv, img, start)
        row = {"start": hex(start), "bytes": img.ends[start] - start, "previous_component": before,
               "owner": "fees", "rule": rule,
               "callers": [{"start": hex(c), "direct": sorted(evidence.get(c, []))} for c in callers]}
        if rule == "type":
            row["loads_type_name"] = any(t.startswith(arg.encode()) for t in own)
        else:
            key, writer = arg
            row["own_key"] = key if any(t.startswith(key.encode()) for t in own) else None
            row["writer"] = hex(writer)
            row["writer_bytes"] = img.ends[writer] - writer
            row["writer_tracker_keys"] = tracker_keys(inv, img, writer)
            chain, hop = [], start
            while hop != writer and len(chain) < 10:
                cs = sorted(img.callers(hop))
                chain.append({"start": hex(hop), "callers": [hex(c) for c in cs]})
                hop = cs[0] if len(cs) == 1 else None
                if hop is None:
                    break
            row["chain"] = chain
        rows.append(row)
    return {"target_sha256": SHA, "windows": rows}


def validate(result):
    """Raise if the recorded facts do not tie each window to fees."""
    spec = {hex(w[0]): w for w in WINDOWS}
    if [r["start"] for r in result["windows"]] != list(spec):
        raise ValueError("window list changed")
    for row in result["windows"]:
        _, _, rule, arg = spec[row["start"]]
        if rule == "type":
            if not row["loads_type_name"]:
                raise ValueError(row["start"] + ": type name not loaded")
            named = {s for c in row["callers"] for d in c["direct"] for s in FEE_STRUCTS
                     if d.startswith("struct %s with " % s)}
            if named != set(FEE_STRUCTS):
                raise ValueError(row["start"] + ": callers do not decode the fees structs")
            continue
        if row["own_key"] != arg[0]:
            raise ValueError(row["start"] + ": own key not loaded")
        if row["writer_tracker_keys"] != [k.decode() for k in TRACKER_KEYS]:
            raise ValueError(row["start"] + ": writer is not a FeeTracker writer")
        chain = row["chain"]
        if not chain or chain[-1]["callers"] != [row["writer"]]:
            raise ValueError(row["start"] + ": chain does not end at the writer")
        if any(len(h["callers"]) != 1 for h in chain):
            raise ValueError(row["start"] + ": a hop has more than one caller")
        if rule == "key" and len(chain) != 1:
            raise ValueError(row["start"] + ": field writer is not called by the writer directly")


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
              "callers", [(c["start"], c["direct"][:1]) for c in row["callers"]],
              "type", row.get("loads_type_name"), "key", row.get("own_key"),
              "chain", [h["start"] for h in row.get("chain", [])], "writer", row.get("writer"),
              row.get("writer_bytes"), row.get("writer_tracker_keys"))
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
