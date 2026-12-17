"""Twin classes of the pinned residual census with a member registered in the current registry.

Reads twin-classes.json and the working-tree registry (shards included). Prints, for the
registry at the current checkout, how many classes now have at least one member whose exact
extent is a registered node115 window while other members are still unregistered. Those
members are candidates for the FDE-twin procedure; nothing is registered here. The output
depends on the registry, so it is logged with the commit, not pinned.
"""
import json, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry


def main():
    reg = load_registry(ROOT)
    exact = {(w["start"], w["end"]) for w in reg["windows"] if w.get("target") == "node115"}
    starts = {s for s, _ in exact}
    rows = json.loads((HERE / "twin-classes.json").read_text())
    open_classes = cand = cand_bytes = closed = 0
    for r in rows:
        n = r["size"]
        m = [int(v, 16) for v in r["members"]]
        done = [v for v in m if (v, v + n) in exact]
        todo = [v for v in m if v not in starts]
        if done and todo:
            open_classes += 1
            cand += len(todo)
            cand_bytes += len(todo) * n
        elif done and not todo:
            closed += 1
    print("twin classes", len(rows))
    print("classes fully registered since the census", closed)
    print("classes with a registered member and unregistered members", open_classes)
    print("unregistered members in those classes", cand, "bytes", cand_bytes)


if __name__ == "__main__":
    main()
