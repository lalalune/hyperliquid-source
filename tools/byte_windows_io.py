"""Replace byte-window entries by id in the sharded research/byte-windows.json registry.

Windows live in the shard files listed under "shards" or in the inline "windows"
list of the index. replace_windows() rewrites each entry in place, in the file
that holds it, keeping the compact formats written by tools/shard_byte_windows.py.
"""
import json
from pathlib import Path

REGISTRY = "research/byte-windows.json"


def replace_windows(root, by_id, evidence_sha256=None, registry_rel=REGISTRY):
    root = Path(root).resolve()
    index_path = root / registry_rel
    index = json.loads(index_path.read_text(encoding="utf-8"))
    for window_id, replacement in by_id.items():
        if not isinstance(replacement, dict) or replacement.get("id") != window_id:
            raise ValueError(
                "replacement id %r does not match its key %r"
                % (replacement.get("id") if isinstance(replacement, dict) else replacement, window_id))
    # Load every shard and confirm each id exists before writing any
    # file: a missing id must not leave earlier shards already
    # rewritten while the index still describes the old registry.
    shards = []
    pending = set(by_id)
    for shard_rel in index.get("shards", []):
        path = root / shard_rel
        shard = json.loads(path.read_text(encoding="utf-8"))
        hit = [w["id"] for w in shard["windows"] if w["id"] in pending]
        shards.append((path, shard, hit))
        pending.difference_update(hit)
    pending.difference_update(
        w["id"] for w in index.get("windows", []) if w["id"] in pending)
    if pending:
        raise KeyError("windows not in registry: " + ", ".join(sorted(pending)))
    for path, shard, hit in shards:
        if not hit:
            continue
        shard["windows"] = [by_id.get(w["id"], w) for w in shard["windows"]]
        path.write_text(json.dumps(shard, separators=(",", ":")) + "\n", encoding="utf-8")
    index["windows"] = [by_id.get(w["id"], w) for w in index.get("windows", [])]
    if evidence_sha256 is not None:
        index["evidence_sha256"] = evidence_sha256
    index_path.write_text(json.dumps(index, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")
