"""Write the windows of records.json to their registry shard and pin the evidence digests."""
import hashlib
import json

from target import HERE

ROOT = HERE.parents[2]
SHARD = "research/byte-windows/foundation-twap-heap-visit-seq.json"


def rows(proof, rel):
    for i, r in enumerate(proof["records"]):
        start = r["start"]
        yield dict(
            id=f"node115-twap-heap-visit-seq-{start:x}",
            label=(f"<<BinaryHeap<Reverse<{r['type']}>> as Deserialize>::SeqVisitor as Visitor>::visit_seq over a byte string, "
                   f"rmp-serde error type, for TwapTracker.running_heap ({start:#x})"),
            component="foundation", dependency="vendored-crates", target="node115", start=start, end=r["end"],
            target_body_sha256=r["target_body_sha256"],
            source=dict(path=f"{rel}/bodies.bin", encoding="binary", offset=r["source_offset"],
                        length=r["end"]-r["start"], body_sha256=r["source_body_sha256"]),
            source_kind="first-party clean-room rebuild",
            boundary_basis=("Complete #115 .eh_frame FDE and post-ThinLTO STT_FUNC of equal length; element type named by the "
                            "caller chain (BinaryHeap reader called only from TwapTracker readers that refer to running_heap)"),
            evidence=f"{rel}/records.json",
            relocations=dict(path=f"{rel}/records.json", pointer=["records", i, "relocations"]))


def main():
    rel = HERE.relative_to(ROOT).as_posix()
    proof = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    windows = list(rows(proof, rel))
    (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=windows), separators=(",", ":")) + "\n", encoding="utf-8")
    path = ROOT / "research/byte-windows.json"
    index = json.loads(path.read_text(encoding="utf-8"))
    index["shards"] = sorted({*index["shards"], SHARD})
    for name in ("bodies.bin", "records.json"):
        index["evidence_sha256"][f"{rel}/{name}"] = hashlib.sha256((HERE / name).read_bytes()).hexdigest()
    path.write_text(json.dumps(index, separators=(",", ":")) + "\n", encoding="utf-8")
    print("registered", len(windows), "in", SHARD)


if __name__ == "__main__":
    main()
