"""Shard-aware read/replace helpers for the #3925 vaults placement packets.

research/byte-windows.json is an index that lists shard files (see tools/shard_byte_windows.py).
load() returns the materialized registry; replace_windows() rewrites windows in whichever
shard (or inline list) holds them and pins new evidence digests in the index.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INDEX = "research/byte-windows.json"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402


def load(path=None):
    path = Path(path) if path else ROOT / INDEX
    if not path.is_absolute():
        path = ROOT / path
    return bp.load_registry(ROOT, str(path.relative_to(ROOT)))


def _dump(obj):
    return json.dumps(obj, separators=(",", ":")) + "\n"


def replace_windows(new_windows, evidence=None, index=None):
    index_path = Path(index) if index else ROOT / INDEX
    idx = json.loads(index_path.read_text(encoding="utf-8"))
    todo = {w["id"]: w for w in new_windows}
    for shard in idx.get("shards", []):
        sp = ROOT / shard
        data = json.loads(sp.read_text(encoding="utf-8"))
        hit = False
        for i, w in enumerate(data["windows"]):
            if w["id"] in todo:
                data["windows"][i] = todo.pop(w["id"])
                hit = True
        if hit:
            sp.write_text(_dump(data), encoding="utf-8")
    for i, w in enumerate(idx.get("windows", [])):
        if w["id"] in todo:
            idx["windows"][i] = todo.pop(w["id"])
    if todo:
        raise KeyError(f"windows not in registry: {sorted(todo)}")
    if evidence:
        idx.setdefault("evidence_sha256", {}).update(evidence)
    index_path.write_text(_dump(idx), encoding="utf-8")


def upsert_windows(new_windows, shard="research/byte-windows/fp-vaults.json", evidence=None, index=None):
    """Replace windows that already exist anywhere; append the rest to shard (idempotent)."""
    present = {w["id"] for w in load(index)["windows"]}
    old = [w for w in new_windows if w["id"] in present]
    fresh = [w for w in new_windows if w["id"] not in present]
    if old:
        replace_windows(old, evidence, index)
    if fresh:
        sp = ROOT / shard
        data = json.loads(sp.read_text(encoding="utf-8"))
        data["windows"].extend(fresh)
        sp.write_text(_dump(data), encoding="utf-8")
    if evidence and not old:
        index_path = Path(index) if index else ROOT / INDEX
        idx = json.loads(index_path.read_text(encoding="utf-8"))
        idx.setdefault("evidence_sha256", {}).update(evidence)
        index_path.write_text(_dump(idx), encoding="utf-8")
    return len(old), len(fresh)


def overlaps(index=None):
    """Pairs of overlapping node115 windows in the materialized registry (index + shards)."""
    ws = sorted((w["start"], w["end"], w["id"]) for w in load(index)["windows"] if w.get("target") == "node115")
    out, reach = [], None
    for w in ws:
        if reach and w[0] < reach[1]:
            out.append((reach, w))
        if not reach or w[1] > reach[1]:
            reach = w
    return out


if __name__ == "__main__" and sys.argv[1:] == ["--overlaps"]:
    pairs = overlaps()
    for a, b in pairs:
        print(a[2], hex(a[0]), hex(a[1]), "overlaps", b[2], hex(b[0]), hex(b[1]))
    print("node115 window overlaps:", len(pairs))
    sys.exit(1 if pairs else 0)
