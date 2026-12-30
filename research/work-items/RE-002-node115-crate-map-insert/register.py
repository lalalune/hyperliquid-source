__doc__ = "Register the windows of records.json in research/byte-windows/rust-alloc-p01-crate-map.json (idempotent). Run from the repository root."
import hashlib
import json
from pathlib import Path

HERE = Path("research/work-items/RE-002-node115-crate-map-insert")
SHARD = "research/byte-windows/rust-alloc-p01-crate-map.json"
WHAT = "alloc (rustc 1.95.0) Handle<NodeRef<Mut, K, V, Leaf>, Edge>::insert_recursing for a BTreeMap from a one-byte enum key to Box<dyn Trait>, called from the base-crate log setup 0x15a3b90 [key and trait are stand-ins]"


def dump(path, value):
    path.write_text(json.dumps(value, separators=(",", ":")) + "\n", encoding="utf-8")


def main():
    rel = HERE.as_posix()
    index_path = Path("research/byte-windows.json")
    index = json.loads(index_path.read_text(encoding="utf-8"))
    if SHARD not in index["shards"]:
        index["shards"].append(SHARD)
    doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    windows = []
    for i, r in enumerate(doc["records"]):
        windows.append(dict(
            id=r["id"], label="%s (%#x)" % (WHAT, r["start"]),
            component="foundation", dependency="rust-alloc", target="node115", start=r["start"], end=r["end"],
            target_body_sha256=r["target_body_sha256"],
            source=dict(path=rel + "/bodies.bin", encoding="binary", offset=r["source_offset"], length=r["size"],
                        body_sha256=r["source_body_sha256"]),
            source_kind="sysroot generic rebuild",
            boundary_basis="Complete #115 .eh_frame FDE equals the rustc 1.95.0 ThinLTO probe function outside its RIP-relative fields; "
                           "each field names the same import, GOT callee, Location, literal or drop glue in both files",
            evidence=rel + "/records.json", relocations=dict(path=rel + "/records.json", pointer=["records", i, "relocations"])))
    dump(Path(SHARD), dict(schema_version=1, windows=windows))
    for name in ("bodies.bin", "records.json"):
        index["evidence_sha256"][rel + "/" + name] = hashlib.sha256((HERE / name).read_bytes()).hexdigest()
    dump(index_path, index)
    print(SHARD, len(windows), sum(w["end"] - w["start"] for w in windows))


if __name__ == "__main__":
    main()
