__doc__ = "Register the windows of records.json in research/byte-windows/rust-alloc-p01-alloy-chains.json (idempotent). Run from the repository root."
import hashlib
import json
from pathlib import Path

HERE = Path("research/work-items/RE-002-node115-alloy-chains-named")
SHARD = "research/byte-windows/rust-alloc-p01-alloy-chains.json"
WHAT = dict(named_chain_from_chain_id="alloy-chains 0.2.37 NamedChain::from_chain_id, the EIP-155 chain ID table (0.2.36 builds the same body)")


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
        f = doc["functions"][r["function"]]
        windows.append(dict(
            id="node115-alloy-chains-named-%x" % r["start"], label="%s (%#x)" % (WHAT[f["kind"]], r["start"]),
            component="foundation", dependency="vendored-crates", target="node115", start=r["start"], end=r["end"],
            target_body_sha256=r["target_body_sha256"],
            source=dict(path=rel + "/bodies.bin", encoding="binary", offset=r["source_offset"], length=r["end"] - r["start"],
                        body_sha256=r["source_body_sha256"]),
            source_kind="published-crate rebuild",
            boundary_basis="Complete #115 .eh_frame FDE equals the Rust 1.95.0 ThinLTO function outside its relocation fields; "
                           "its switch table entries are equal and every operand resolves consistently",
            evidence=rel + "/records.json", relocations=dict(path=rel + "/records.json", pointer=["records", i, "relocations"])))
    dump(Path(SHARD), dict(schema_version=1, windows=windows))
    for name in ("bodies.bin", "records.json"):
        index["evidence_sha256"][rel + "/" + name] = hashlib.sha256((HERE / name).read_bytes()).hexdigest()
    dump(index_path, index)
    print(SHARD, len(windows), sum(w["end"] - w["start"] for w in windows))


if __name__ == "__main__":
    main()
