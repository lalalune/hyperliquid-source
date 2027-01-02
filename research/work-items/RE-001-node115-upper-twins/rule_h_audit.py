#!/usr/bin/env python3
"""Rule (h) audit of the RE-001-node115-upper-twins* masked-twin packets.

A twin may reuse its sibling's source body only when every relocation-masked
site resolves to the same destination in twin and sibling (same callees and
the same .rodata / GOT slots). This script recomputes, from node #115 bytes,
both destinations of every PC-relative relocation field of every record,
checks them against the recorded site_values, lists the records whose
destinations differ, and asserts that none of those records backs a
registered window. Run from the repository root:

    python3 research/work-items/RE-001-node115-upper-twins/rule_h_audit.py
"""
import hashlib, json, struct, sys
from pathlib import Path


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

TEXT_DELTA = 0x1000
PC_RELATIVE = (2, 4, 9, 41, 42)  # PC32, PLT32, GOTPCREL, GOTPCRELX, REX_GOTPCRELX
BIN = (ROOT / "artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(BIN).hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKETS = sorted(p.name for p in (ROOT / "research/work-items").glob("RE-001-node115-upper-twins*")
                 if (p / "comparison.json").exists())


def resolved(start, offset, addend):
    disp = struct.unpack_from("<i", BIN, start + offset - TEXT_DELTA)[0]
    return start + offset + disp - addend


def main():
    windows = byte_progress.load_registry(str(ROOT))["windows"]
    registered = {(w["evidence"], w["start"]): w["id"] for w in windows}
    out = dict(rule="twin reuse requires equal call destinations and referenced data at every masked site",
               packets={})
    total = dict(records=0, same=0, differ=0, differ_registered=0)
    for name in PACKETS:
        ev = f"research/work-items/{name}/comparison.json"
        recs = json.loads((ROOT / ev).read_text())["records"]
        same, differ = [], []
        for r in recs:
            rows = r["relocations"]
            assert _strict_all(x.get("kind", x.get("type")) in PC_RELATIVE for x in rows), (name, hex(r["start"]))
            pairs = [(resolved(r["sibling_start"], x["offset"], x["addend"]),
                      resolved(r["start"], x["offset"], x["addend"])) for x in rows]
            assert [[x["offset"], a, b] for x, (a, b) in zip(rows, pairs)] == r["site_values"], hex(r["start"])
            ok = all(a == b for a, b in pairs)
            (same if ok else differ).append(r)
            if not ok:
                assert (ev, r["start"]) not in registered, registered.get((ev, r["start"]))
        reg_same = sum((ev, r["start"]) in registered for r in same)
        out["packets"][name] = dict(
            records=len(recs), same_destinations=len(same), same_bytes=sum(r["bytes"] for r in same),
            same_registered=reg_same,
            differing_destinations=len(differ), differing_bytes=sum(r["bytes"] for r in differ),
            retired_starts=[hex(r["start"]) for r in differ])
        print(name, "records", len(recs), "same", len(same), sum(r["bytes"] for r in same),
              "registered", reg_same, "differ", len(differ), sum(r["bytes"] for r in differ), "registered 0")
        total["records"] += len(recs); total["same"] += len(same); total["differ"] += len(differ)
    out["total"] = total
    print("total", total)
    if "--write" in sys.argv:
        (Path(__file__).parent / "rule-h-audit.json").write_text(json.dumps(out, indent=1) + "\n")


if __name__ == "__main__":
    main()
