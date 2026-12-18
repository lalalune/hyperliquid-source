"""Replace byte-window entries by id in the sharded research/byte-windows.json registry.

Windows live in the shard files listed under "shards" or in the inline "windows"
list of the index. replace_windows() rewrites each entry in place, in the file
that holds it, keeping the compact formats written by tools/shard_byte_windows.py.
"""
import json
from pathlib import Path

REGISTRY = "research/byte-windows.json"


def replace_windows(root, by_id, evidence_sha256=None, registry_rel=REGISTRY):
    # A replacement filed under one id but carrying another (or no id)
    # would silently rename the registry entry it lands on, so refuse
    # it before reading or writing anything.
    for window_id, entry in by_id.items():
        if not isinstance(entry, dict) or entry.get("id") != window_id:
            raise ValueError(
                "replacement for %r must be an entry with that id" % (window_id,)
            )
    root = Path(root).resolve()
    index_path = root / registry_rel
    index = json.loads(index_path.read_text(encoding="utf-8"))
    pending = set(by_id)
    # Read every shard and resolve every requested id before writing
    # anything: a missing id must not leave earlier shards rewritten
    # while the index still describes the old registry.
    shards = []
    for shard_rel in index.get("shards", []):
        path = root / shard_rel
        shard = json.loads(path.read_text(encoding="utf-8"))
        # Match against by_id, not pending: pending only tracks ids not
        # seen yet, so an id duplicated across shards (or in a shard and
        # the index) must still be replaced in every file that holds it,
        # not just the first one.
        hit = [w["id"] for w in shard["windows"] if w["id"] in by_id]
        if hit:
            shard["windows"] = [by_id.get(w["id"], w) for w in shard["windows"]]
            shards.append((path, shard))
            pending.difference_update(hit)
    hit = [w["id"] for w in index.get("windows", []) if w["id"] in by_id]
    index["windows"] = [by_id.get(w["id"], w) for w in index.get("windows", [])]
    pending.difference_update(hit)
    if pending:
        raise KeyError("windows not in registry: " + ", ".join(sorted(pending)))
    for path, shard in shards:
        path.write_text(json.dumps(shard, separators=(",", ":")) + "\n", encoding="utf-8")
    if evidence_sha256 is not None:
        index["evidence_sha256"] = evidence_sha256
    index_path.write_text(json.dumps(index, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")
