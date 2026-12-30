"""Re-derive the owner of three node 115 windows that only FeeTracker writers reach.

Every fact is read from the captured ELF with the RE-004 fees owner inventory scanner
and from the committed byte-window registry. Nothing is executed.
"""
import argparse
import glob
import hashlib
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
INVENTORY = HERE.parent / "RE-004-node115-fees-owner-inventory"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ROOT_KEY = b"referrer_states"
OWN_KEY = b"t"
WINDOWS = (  # window start, previous component, FeeTracker writer that loads referrer_states
    (0x27668a0, "exchange", 0x28b7980),
    (0x3c1edf0, "exchange", 0x3c1cf50),
    (0x5197d30, "exchange", 0x54996a0),
)


def load_inventory():
    spec = importlib.util.spec_from_file_location("fees_owner_inventory", INVENTORY / "inventory.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def registry():
    rows = {}
    paths = ["research/byte-windows.json"] + sorted(glob.glob("research/byte-windows/*.json", root_dir=ROOT))
    for path in paths:
        for w in json.loads((ROOT / path).read_text(encoding="utf-8")).get("windows", []):
            if w.get("target") == "node115":
                rows[w["start"]] = w
    return rows


def analyse(inv, img):
    reg = registry()
    rows = []
    for start, before, writer in WINDOWS:
        chain, hop = [], start
        while hop != writer and len(chain) < 10:
            callers = sorted(img.callers(hop))
            chain.append({"start": hex(hop), "callers": [hex(c) for c in callers]})
            hop = callers[0] if len(callers) == 1 else None
            if hop is None:
                break
        texts = inv.lea_text(img, writer, img.ends[writer], 40)
        own = inv.lea_text(img, start, img.ends[start], 40)
        w = reg.get(writer, {})
        rows.append({
            "start": hex(start), "bytes": img.ends[start] - start, "previous_component": before,
            "owner": "fees", "chain": chain, "writer": hex(writer),
            "writer_component": w.get("component"), "writer_label": w.get("label"),
            "writer_loads_referrer_states": any(ROOT_KEY in t for t in texts),
            "loads_key_t": any(t.startswith(OWN_KEY) for t in own),
        })
    return {"target_sha256": SHA, "windows": rows}


def validate(result):
    """Raise unless each window is reached only through a fees FeeTracker writer."""
    for row in result["windows"]:
        chain = row["chain"]
        if not chain or chain[-1]["callers"] != [row["writer"]]:
            raise ValueError(row["start"] + ": chain does not end at the writer")
        if any(len(h["callers"]) != 1 for h in chain):
            raise ValueError(row["start"] + ": a hop has more than one caller")
        if row["writer_component"] != "fees" or "FeeTracker" not in (row["writer_label"] or ""):
            raise ValueError(row["start"] + ": writer is not a registered fees FeeTracker writer")
        if not row["writer_loads_referrer_states"] or not row["loads_key_t"]:
            raise ValueError(row["start"] + ": key evidence missing")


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
        print(row["start"], row["bytes"], row["previous_component"], "->", row["owner"],
              "chain", [h["start"] for h in row["chain"]], "writer", row["writer"], row["writer_label"],
              "referrer_states", row["writer_loads_referrer_states"], "key t", row["loads_key_t"])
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
