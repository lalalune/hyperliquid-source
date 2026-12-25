"""Check the owner corrections of consensus byte windows that hold l1-crate types.

Reads artifacts/node/115/hl-node as data. Standard library only. See README.md.
"""
import argparse
import copy
import csv
import hashlib
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))
from image import Image

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def stored(code, key):
    """True when the body writes a three-byte key as a word store and a byte store at offset 2."""
    if len(key) != 3:
        return False
    word = re.search(rb"\x66[\x41\x42\x43]?\xc7[\x00-\xff]{2}" + re.escape(key[:2]), code)
    tail = re.search(rb"\xc6\x44[\x00-\xff]\x02" + re.escape(key[2:]), code)
    return bool(word and tail)


def check(img, spec, rows):
    errors, counts = [], {}
    for t in spec["type_paths"]:
        text = t["text"].encode()
        if img.read(int(t["address"], 16), len(text)) != text:
            errors.append("type path " + t["text"])
    for chain in spec["chains"]:
        path = [int(a, 16) for a in chain["path"]]
        for a, b in zip(path, path[1:]):
            if a not in img.fde or b not in img.refs(a)[0]:
                errors.append(f"chain edge {a:#x} -> {b:#x}")
        if chain["source"] not in img.sources(path[0]):
            errors.append("chain source " + chain["path"][0])
    for r in rows:
        fam = spec["families"][r["family"]]
        start, end = int(r["start"], 16), int(r["end"], 16)
        if img.fde.get(start) != end:
            errors.append(f"extent {start:#x}")
            continue
        code = img.read(start, end - start)
        texts = [img.read(t, 48) for t in img.refs(start)[1]]
        for key in fam["keys"]:
            if not any(x.startswith(key.encode()) for x in texts) and not stored(code, key.encode()):
                errors.append(f"key {key} {start:#x}")
        caller = fam.get("callers", {}).get(r["start"])
        if "callers" in fam and (caller is None or start not in img.refs(int(caller, 16))[0]):
            errors.append(f"caller {start:#x}")
        if r["new_component"] != fam["new_component"]:
            errors.append(f"component {start:#x}")
        counts[r["family"]] = counts.get(r["family"], 0) + 1
    for name, fam in spec["families"].items():
        if counts.get(name) != fam["windows"]:
            errors.append(f"count {name} {counts.get(name)}")
    return errors, counts


def registry(rows, spec):
    sys.path.insert(0, str(ROOT / "tools"))
    sys.path.insert(0, str(HERE.parent / "RE-001-node115-four-list-owner-moves"))
    import byte_progress
    from owner_moves import before  # RE-001-node115-four-list-owner-moves moved UserUsd on to bridge
    live = {}
    for w in before(byte_progress.load_registry(ROOT, "research/byte-windows.json")["windows"]):
        if w["target"] == "node115":
            live.setdefault(w["start"], []).append(w["component"])
    stale = [(r["start"], live.get(int(r["start"], 16))) for r in rows
             if live.get(int(r["start"], 16)) != [r["new_component"]]]
    for fam in spec["families"].values():
        for caller in fam.get("callers", {}).values():
            if live.get(int(caller, 16)) != [fam["new_component"]]:
                stale.append(("caller " + caller, live.get(int(caller, 16))))
    return stale


def controls(img, spec, rows):
    def bad(edit):
        s, r = copy.deepcopy(spec), copy.deepcopy(rows)
        edit(s, r)
        return bool(check(img, s, r)[0])
    yield "type path", bad(lambda s, r: s["type_paths"][0].update(text="node::hard_quorum_policy::NoVoter"))
    yield "chain edge", bad(lambda s, r: s["chains"][0]["path"].__setitem__(1, hex(img.starts[0])))
    yield "chain source", bad(lambda s, r: s["chains"][0].update(source="node/src/consensus/state.rs"))
    yield "extent", bad(lambda s, r: r[0].update(end=hex(int(r[0]["end"], 16) + 1)))
    yield "caller", bad(lambda s, r: s["families"]["HardQuorumPolicy"]["callers"].update({"0x2758030": "0x28a7090"}))
    yield "key", bad(lambda s, r: s["families"]["ValueState"].update(keys=["last_vote_round"]))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--no-registry", action="store_true")
    args = ap.parse_args()
    raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    if hashlib.sha256(raw).hexdigest() != SHA:
        sys.exit("wrong target digest")
    img = Image(raw)
    spec = json.loads((HERE / "families.json").read_text())
    rows = list(csv.DictReader((HERE / "windows.tsv").open(), delimiter="\t"))
    errors, counts = check(img, spec, rows)
    stale = [] if args.no_registry else registry(rows, spec)
    for name in counts:
        print(name, counts[name], "windows ->", spec["families"][name]["new_component"])
    total = sum(int(r["end"], 16) - int(r["start"], 16) for r in rows)
    print("windows", len(rows), "bytes", total)
    print("type paths", len(spec["type_paths"]), "caller chains", len(spec["chains"]))
    print("errors", errors[:10], "registry mismatches", stale[:10])
    ok = not errors and not stale
    if args.self_test:
        for name, rejected in controls(img, spec, rows):
            print("control", name, "rejected" if rejected else "ACCEPTED")
            ok &= rejected
    sys.exit(not ok)


if __name__ == "__main__":
    main()
