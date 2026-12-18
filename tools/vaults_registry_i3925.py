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


def _by_id(new_windows):
    """Index replacement windows by id, refusing duplicate input ids.

    A dict comprehension would silently keep only the last record for a
    repeated id, and upsert would append both copies of a fresh id,
    leaving duplicate ids that load_coverage rejects. Refuse instead,
    before anything is written.
    """
    todo = {}
    for w in new_windows:
        if w["id"] in todo:
            raise ValueError(f"duplicate window id in input: {w['id']}")
        todo[w["id"]] = w
    return todo


def replace_windows(new_windows, evidence=None, index=None):
    index_path = Path(index) if index else ROOT / INDEX
    idx = json.loads(index_path.read_text(encoding="utf-8"))
    todo = _by_id(new_windows)
    # Read every shard and confirm every id is registered before writing
    # any of them, so an unknown id cannot leave earlier shards rewritten
    # with the index (and its evidence pins) still describing the old set.
    shards = []
    found = set()
    for shard in idx.get("shards", []):
        sp = ROOT / shard
        data = json.loads(sp.read_text(encoding="utf-8"))
        shards.append((sp, data))
        found.update(w["id"] for w in data["windows"] if w["id"] in todo)
    found.update(w["id"] for w in idx.get("windows", []) if w["id"] in todo)
    missing = sorted(set(todo) - found)
    if missing:
        raise KeyError(f"windows not in registry: {missing}")
    for sp, data in shards:
        hit = False
        for i, w in enumerate(data["windows"]):
            if w["id"] in todo:
                # Replace every copy: an id present both inline and in a
                # shard must not keep a stale second record.
                data["windows"][i] = todo[w["id"]]
                hit = True
        if hit:
            sp.write_text(_dump(data), encoding="utf-8")
    for i, w in enumerate(idx.get("windows", [])):
        if w["id"] in todo:
            idx["windows"][i] = todo[w["id"]]
    if evidence:
        idx.setdefault("evidence_sha256", {}).update(evidence)
    index_path.write_text(_dump(idx), encoding="utf-8")


def upsert_windows(new_windows, shard="research/byte-windows/fp-vaults.json", evidence=None, index=None):
    """Replace windows that already exist anywhere; append the rest to shard (idempotent)."""
    new_windows = list(new_windows)
    _by_id(new_windows)
    present = {w["id"] for w in load(index)["windows"]}
    old = [w for w in new_windows if w["id"] in present]
    fresh = [w for w in new_windows if w["id"] not in present]
    if fresh:
        # Fresh windows appended to a shard the index does not list are
        # invisible to load(), so a rerun would append them again. Refuse
        # before replacing anything, and confirm the shard parses.
        index_path = Path(index) if index else ROOT / INDEX
        idx = json.loads(index_path.read_text(encoding="utf-8"))
        listed = {str(Path(s)) for s in idx.get("shards", [])}
        if str(Path(shard)) not in listed:
            raise ValueError(f"fresh windows would go to unlisted shard: {shard}")
        json.loads((ROOT / shard).read_text(encoding="utf-8"))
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
    ws = []
    for w in load(index)["windows"]:
        if w.get("target") != "node115":
            continue
        start, end = w.get("start"), w.get("end")
        # An empty or inverted window overlaps nothing, so the sweep
        # below reported it as overlapping whatever wide window
        # contains its start. A malformed range is an error, never
        # an overlap pair (mirrors tools/byte_window_overlaps.py).
        if type(start) is not int or type(end) is not int or end <= start:
            raise ValueError(
                f"window {w.get('id')!r} has malformed range [{start!r}, {end!r})")
        ws.append((start, end, w["id"]))
    ws.sort()
    out, reach = [], None
    for w in ws:
        if reach and w[0] < reach[1]:
            out.append((reach, w))
        if not reach or w[1] > reach[1]:
            reach = w
    return out


def main(argv):
    if argv != ["--overlaps"]:
        # A mistyped flag must not read as a clean overlap report:
        # previously any other argument (or none) exited 0 silently.
        print("usage: vaults_registry_i3925.py --overlaps", file=sys.stderr)
        return 2
    pairs = overlaps()
    for a, b in pairs:
        print(a[2], hex(a[0]), hex(a[1]), "overlaps", b[2], hex(b[0]), hex(b[1]))
    print("node115 window overlaps:", len(pairs))
    return 1 if pairs else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
