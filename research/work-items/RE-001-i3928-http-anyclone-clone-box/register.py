"""Write the windows of records.json to their registry shard and pin the evidence digests."""
from pathlib import Path
import hashlib
import json

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SHARD = "research/byte-windows/foundation-http-anyclone-clone-box.json"
OWNER = "foundation"
LABELS = {
    0x25EBD70: "http::extensions::AnyClone::clone_box for a 17-byte align-1 Clone type, std::net::IpAddr by layout (0x25ebd70)",
}


WITHDRAWN = {
    0x25EBD70: "extent already registered by RE-001-i3929-shared-copy-vtable (node115-shared-copy-vtable-25ebd70, "
               "merged 3cef1f8dfb at 2026-12-23T08:13Z) before this packet landed (1f0bc1d972, 09:52Z); "
               "comparison kept, not registered",
}


def rows(proof, rel):
    for i, r in enumerate(proof["records"]):
        start = r["start"]
        if start in WITHDRAWN:
            continue
        yield dict(
            id=f"node115-http-anyclone-clone-box-{start:x}", label=LABELS[start], component=OWNER,
            target="node115", start=start, end=r["end"], target_body_sha256=r["target_body_sha256"],
            source=dict(path=f"{rel}/bodies.bin", encoding="binary", offset=r["source_offset"],
                        length=r["end"] - r["start"], body_sha256=r["source_body_sha256"]),
            source_kind="sysroot and published-crate rebuild",
            boundary_basis="Complete #115 .eh_frame FDE and post-ThinLTO STT_FUNC of equal length; "
                           "returned vtable 0x6433038 holds size 17, align 1 and the AnyClone method slots",
            evidence=f"{rel}/records.json",
            relocations=dict(path=f"{rel}/records.json", pointer=["records", i, "relocations"]),
            dependency="vendored-crates")


def main():
    rel = HERE.relative_to(ROOT).as_posix()
    proof = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    windows = list(rows(proof, rel))
    withdrawn = [dict(start=hex(r["start"]), end=hex(r["end"]), reason=WITHDRAWN[r["start"]])
                 for r in proof["records"] if r["start"] in WITHDRAWN]
    (HERE / "withdrawn.json").write_text(json.dumps(dict(withdrawn=withdrawn), indent=1) + "\n", encoding="utf-8")
    path = ROOT / "research/byte-windows.json"
    index = json.loads(path.read_text(encoding="utf-8"))
    if windows:
        (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=windows), separators=(",", ":")) + "\n", encoding="utf-8")
        index["shards"] = sorted({*index["shards"], SHARD})
    else:
        (ROOT / SHARD).unlink(missing_ok=True)
        index["shards"] = sorted(set(index["shards"]) - {SHARD})
    for name in ("bodies.bin", "records.json"):
        index["evidence_sha256"][f"{rel}/{name}"] = hashlib.sha256((HERE / name).read_bytes()).hexdigest()
    path.write_text(json.dumps(index, separators=(",", ":")) + "\n", encoding="utf-8")
    print("registered", len(windows), "in", SHARD)


if __name__ == "__main__":
    main()
