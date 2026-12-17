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
    # Load every shard and resolve every requested id before writing
    # anything: writing shards as they are scanned left the registry
    # half-replaced when a later id turned out to be missing (the
    # KeyError arrived after earlier shard files were rewritten).
    shards = []
    for shard_rel in index.get("shards", []):
        path = root / shard_rel
        shards.append((path, json.loads(path.read_text(encoding="utf-8"))))
    pending = set(by_id)
    for _path, shard in shards:
        pending.difference_update(
            w["id"] for w in shard["windows"] if w["id"] in pending)
    pending.difference_update(
        w["id"] for w in index.get("windows", []) if w["id"] in pending)
    if pending:
        raise KeyError("windows not in registry: " + ", ".join(sorted(pending)))
    for path, shard in shards:
        if any(w["id"] in by_id for w in shard["windows"]):
            shard["windows"] = [by_id.get(w["id"], w) for w in shard["windows"]]
            path.write_text(json.dumps(shard, separators=(",", ":")) + "\n", encoding="utf-8")
    index["windows"] = [by_id.get(w["id"], w) for w in index.get("windows", [])]
    if evidence_sha256 is not None:
        index["evidence_sha256"] = evidence_sha256
    index_path.write_text(json.dumps(index, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")
