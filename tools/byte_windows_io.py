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
    # Read every shard and resolve every requested id before writing
    # anything: an unknown id (or an unreadable shard) used to raise
    # only after earlier shards had already been rewritten, leaving
    # the registry half-updated with the old evidence digest.
    shards = []
    known = {w["id"] for w in index.get("windows", [])}
    for shard_rel in index.get("shards", []):
        path = root / shard_rel
        shard = json.loads(path.read_text(encoding="utf-8"))
        shards.append((path, shard))
        known.update(w["id"] for w in shard["windows"])
    pending = set(by_id) - known
    if pending:
        raise KeyError("windows not in registry: " + ", ".join(sorted(pending)))
    for path, shard in shards:
        if not any(w["id"] in by_id for w in shard["windows"]):
            continue
        shard["windows"] = [by_id.get(w["id"], w) for w in shard["windows"]]
        path.write_text(json.dumps(shard, separators=(",", ":")) + "\n", encoding="utf-8")
    index["windows"] = [by_id.get(w["id"], w) for w in index.get("windows", [])]
    if evidence_sha256 is not None:
        index["evidence_sha256"] = evidence_sha256
    index_path.write_text(json.dumps(index, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")
