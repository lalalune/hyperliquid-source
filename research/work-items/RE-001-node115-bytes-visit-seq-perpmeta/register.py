"""Write the windows of records.json to their registry shard and pin the evidence digests."""
import hashlib
import json

from target import HERE

ROOT = HERE.parents[2]
SHARD = "research/byte-windows/assets-bytes-visit-seq-perpmeta.json"


def elsewhere():
    """Extents that another packet registered first. They are matched here too, and get no second window."""
    path = HERE / "registered-elsewhere.txt"
    return {int(x, 16) for x in path.read_text(encoding="utf-8").split()} if path.exists() else set()


def rows(proof, owners, rel):
    held = elsewhere()
    for i, r in enumerate(proof["records"]):
        named = "the function" if r["basis"]["kind"] == "own text" else "its callers"
        start, name = r["start"], r["type"]
        if start in held:
            continue
        yield dict(
            id=f"node115-bytes-visit-seq-perpmeta-{start:x}",
            label=(f"rmp-serde Deserializer::any_inner for the {name} visitor ({start:#x})"
                   if "::any_inner::" in proof["models"][r["model"]]["role"]
                   else f"{name}::visit_seq over a byte string, rmp-serde error type ({start:#x})"),
            component=owners[name], target="node115", start=start, end=r["end"],
            target_body_sha256=r["target_body_sha256"],
            source=dict(path=f"{rel}/bodies.bin", encoding="binary", offset=r["source_offset"],
                        length=r["end"]-r["start"], body_sha256=r["source_body_sha256"]),
            source_kind="first-party clean-room rebuild",
            boundary_basis=f"Complete #115 .eh_frame FDE and post-ThinLTO STT_FUNC of equal length; struct named by {named}",
            evidence=f"{rel}/records.json",
            relocations=dict(path=f"{rel}/records.json", pointer=["records", i, "relocations"]))


def main():
    rel = HERE.relative_to(ROOT).as_posix()
    proof, owners = (json.loads((HERE / n).read_text(encoding="utf-8")) for n in ("records.json", "owners.json"))
    windows = list(rows(proof, owners, rel))
    (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=windows), separators=(",", ":")) + "\n", encoding="utf-8")
    path = ROOT / "research/byte-windows.json"
    index = json.loads(path.read_text(encoding="utf-8"))
    index["shards"] = sorted({*index["shards"], SHARD})
    for name in ("bodies.bin", "records.json"):
        index["evidence_sha256"][f"{rel}/{name}"] = hashlib.sha256((HERE / name).read_bytes()).hexdigest()
    path.write_text(json.dumps(index, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")
    print("registered", len(windows), "in", SHARD)


if __name__ == "__main__":
    main()
