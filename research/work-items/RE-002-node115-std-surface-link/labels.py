"""Label corrections for registered windows whose old name is contradicted by the node (labels.json).

labels.py --apply       write the corrected labels into the byte-window registry
labels.py --check       require the registry to carry the corrected labels
labels.py --audit DIR   re-derive the contradictions from a fresh build and compare with labels.json
"""
import json, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent; ROOT = HERE.parents[2]
sys.path[:0] = [str(HERE), str(ROOT / "tools")]
rows = json.loads((HERE / "labels.json").read_text())["corrections"]

def registered():
    from byte_progress import load_registry
    ids = {r["id"] for r in rows}
    return {w["id"]: w for w in load_registry(ROOT)["windows"] if w["id"] in ids}

if sys.argv[1] == "--apply":
    fix = {r["id"]: r for r in rows}
    files = [ROOT / "research/byte-windows.json", *sorted((ROOT / "research/byte-windows").glob("*.json"))]
    for f in files:
        text = f.read_text(); data = json.loads(text); changed = False
        for w in data.get("windows", []):  # by id: two windows may share one old label
            r = fix.get(w["id"])
            if r and w["label"] == r["old_label"]: w["label"] = r["label"]; changed = True
        if changed: f.write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":")) + "\n")
    print("applied", len(rows))
elif sys.argv[1] == "--check":
    cur = registered(); wrong = [r["id"] for r in rows if r["id"] in cur and cur[r["id"]]["label"] == r["old_label"]]
    if wrong: raise SystemExit("old labels still registered: " + ", ".join(wrong))
    print("CHECKED", len(rows), "corrected labels")
elif sys.argv[1] == "--audit":
    from relmatch import run
    import re
    hits = run([sys.argv[2]], minb=3, every=True, log=lambda *a: None); n = 0
    for r in rows:
        h = hits[int(r["start"], 16)]; old = re.sub(r"\.llvm\.\d+$", "", re.search(r"_R[A-Za-z0-9_]+", r["old_label"]).group())
        mine = [x for x in h if x["symbol"] == old]; good = [x for x in h if not x["differs"] and not x["unverified"] and x["equal"]]
        if not mine or any(not x["differs"] for x in mine) or not good: raise SystemExit("not reproduced: " + r["id"])
        n += 1
    print("AUDITED", n, "old names contradicted and replacement names fully resolved")
