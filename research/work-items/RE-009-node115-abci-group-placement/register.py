"""Point the accepted windows at linked.bin, in the shard that already owns them."""
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()


def encode(value, ascii_only):
    return (json.dumps(value, separators=(",", ":"), ensure_ascii=ascii_only) + "\n").encode()


def load(path):
    """Keep each shard's own string escaping so other windows stay byte-identical."""
    raw = path.read_bytes()
    value = json.loads(raw)
    style, = [a for a in (False, True) if encode(value, a) == raw][:1]
    return value, style


def main():
    rows = {r["start"]: r for r in json.loads((HERE / "records.json").read_bytes())["rows"] if r["accepted"]}
    index_path = ROOT / "research/byte-windows.json"
    index, index_style = load(index_path)
    seen = set()
    for path in [ROOT / s for s in index["shards"]] + [index_path]:
        doc, style = (index, index_style) if path == index_path else load(path)
        changed = False
        for w in doc["windows"]:
            row = rows.get(w["start"]) if w["target"] == "node115" else None
            if row is None:
                continue
            assert w["end"] == row["end"] and w["component"] == "abci" and w["start"] not in seen
            seen.add(w["start"])
            if w["evidence"] == REL + "/records.json":
                continue
            assert w["relocations"] and w["source"]["body_sha256"] == row["source_sha256"]
            w["prior_candidate"] = {k: w[k] for k in
                                    ("source", "relocations", "boundary_basis", "evidence", "source_kind")}
            w["source"] = dict(path=REL + "/linked.bin", offset=row["offset"], length=row["end"] - row["start"],
                               encoding="binary", body_sha256=row["linked_sha256"])
            w["relocations"] = None
            w["evidence"] = REL + "/records.json"
            changed = True
        if changed and path != index_path:
            path.write_bytes(encode(doc, style))
    assert seen == set(rows), "missing window"
    for name in ("linked.bin", "records.json"):
        index["evidence_sha256"][f"{REL}/{name}"] = hashlib.sha256((HERE / name).read_bytes()).hexdigest()
    index_path.write_bytes(encode(index, index_style))
    print("registered", len(seen))


if __name__ == "__main__":
    main()
