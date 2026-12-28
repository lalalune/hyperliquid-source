"""Apply the label corrections of this packet to the byte-window shards (idempotent).

Run from the repo root: python3 research/work-items/RE-002-i11389-anyhow-errorvtable-types/relabel.py [--check]
Each new label is derived from types.json; --check only verifies that the registry already carries them.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
REF = "RE-002-i11389-anyhow-errorvtable-types"


def wanted():
    rows = json.loads((HERE / "types.json").read_text(encoding="utf-8"))
    out = {}
    for r in [x for x in rows if "E" in x]:
        e = r["E"][0]
        t = r["error_vtable"]
        s = r["slots"]
        ids = r["slot_windows"]
        why = f"ErrorVTable {t}; its dyn Error vtable {r['dyn_error_vtable']} carries the registered {e} Debug/Display methods; {REF}"
        out[ids["object_ref"]] = (f"anyhow object_ref::<{e}> {s['object_ref']} (slot 1 of {why}). Same compiled body as "
                                  f"node115-foundation-anyhow-14cb650 (0x14cb650), but 1 of 1 callee/data referents differ: "
                                  f"+0x7 0x63f9a38->{r['dyn_error_vtable']}")  # form of RE-001 search.label (NAMED)
        out[ids["object_boxed"]] = f"anyhow object_boxed::<{e}> {s['object_boxed']} (slot 2 of {why})"
        out[ids["object_downcast"]] = f"anyhow object_downcast::<{e}> {s['object_downcast']} (slot 3 of {why}) [FDE twin of 0x14cba20; relocation destinations unverified]"
    by_slot = {}
    for r in [x for x in rows if "E" in x]:
        for n in ("object_drop", "object_drop_rest"):
            if r["slot_windows"][n] and r["slot_windows"][n] != "node115-i11389-anyhow-hyper-objdrop-16bf930":
                by_slot.setdefault((r["slot_windows"][n], r["slots"][n], n), []).append((r["E"][0], r["error_vtable"]))
    for (wid, addr, n), users in sorted(by_slot.items()):
        es = ", ".join(f"{e} ({t})" for e, t in users)
        slot = 0 if n == "object_drop" else 4
        out[wid] = (f"anyhow {n} {addr}: one folded body in ErrorVTable slot {slot} for E = {es}; "
                    f"not the io::Error tables, which use 0x14cbce0 ({REF}) [FDE twin of 0x14cbce0; relocation destinations unverified]")
    return out


def main():
    want = wanted()
    check = "--check" in sys.argv
    seen = {}
    for p in sorted((ROOT / "research/byte-windows").glob("*.json")):
        d = json.loads(p.read_text(encoding="utf-8"))
        ch = False
        for w in d.get("windows", []):
            if w.get("id") in want:
                seen[w["id"]] = p.name
                if w["label"] != want[w["id"]]:
                    if check:
                        raise SystemExit(f"label not applied: {w['id']}")
                    w["label"] = want[w["id"]]
                    ch = True
        if ch:
            p.write_text(json.dumps(d, separators=(',', ':')) + "\n", encoding="utf-8")
    missing = sorted(set(want) - set(seen))
    if missing:
        raise SystemExit(f"windows not found: {missing}")
    for k in sorted(want):
        print(f"{k}\t{seen[k]}\t{want[k]}")
    print(f"{len(want)} labels {'verified' if check else 'applied'}")


if __name__ == "__main__":
    main()
