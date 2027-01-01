"""Rank twin classes of the pinned census that still have no covered member in the current registry.

A class is open when no registered node115 window overlaps any of its members. Open classes are
ranked by member count times body size: one compiler match plus relocation proofs could close all
members. Each class gets the Location-path label of its first member (levels.py helper). The
result depends on the registry, so priorities.json records the commit it was made at; it is a
dated work list, not pinned evidence. Read-only unless --write.
"""
import argparse, bisect, importlib.util, json, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry

spec = importlib.util.spec_from_file_location("re001_direct_call_closure_levels",
                                              ROOT / "research/work-items/RE-001-node115-direct-call-closure/levels.py")
levels = importlib.util.module_from_spec(spec)
spec.loader.exec_module(levels)


def build(top):
    reg = load_registry(ROOT)
    iv = sorted((w["start"], w["end"]) for w in reg["windows"] if w.get("target") == "node115")
    starts = [s for s, _ in iv]

    def covered(a, n):
        i = bisect.bisect_right(starts, a + n - 1)
        return any(e > a for _, e in iv[max(0, i - 64):i])

    rows = json.loads((HERE / "twin-classes.json").read_text())
    open_rows = [r for r in rows if not any(covered(int(v, 16), r["size"]) for v in r["members"])]
    open_rows.sort(key=lambda r: (-len(r["members"]) * r["size"], int(r["members"][0], 16)))
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    picked = open_rows[:top]
    labels = levels.location_labels(data, [(int(r["members"][0], 16), r["size"]) for r in picked])
    out = []
    for r in picked:
        lab, paths = labels[int(r["members"][0], 16)]
        out.append({"first_member": r["members"][0], "members": len(r["members"]), "size": r["size"],
                    "total_bytes": len(r["members"]) * r["size"], "label": lab, "paths": paths,
                    "all_members": r["members"]})
    return {"classes": len(rows), "open_classes": len(open_rows),
            "open_member_extents": sum(len(r["members"]) for r in open_rows),
            "open_member_bytes": sum(len(r["members"]) * r["size"] for r in open_rows)}, out


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--top", type=int, default=100)
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    head, out = build(a.top)
    commit = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    print(json.dumps(head, sort_keys=True))
    for r in out[:20]:
        print(r["members"], r["size"], r["total_bytes"], r["first_member"], r["label"])
    if a.write:
        doc = {"registry_commit": commit, "note": "dated work list; recompute with priorities.py", **head, "top": out}
        (HERE / "priorities.json").write_text(json.dumps(doc, indent=1, sort_keys=True) + chr(10))
        print("written")


if __name__ == "__main__":
    main()
