"""Write the windows of records.json to their registry shard and pin the evidence digests."""
from pathlib import Path
import hashlib
import json

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SHARD = "research/byte-windows/foundation-paramtype-display.json"
LABEL = ("ethabi (18.0.0) <&ethabi::ParamType as core::fmt::Display>::fmt, ParamType Display and Writer::write "
         "inlined: write!(f, \"{{}}\", Writer::write_for_abi(param, true)) ({:#x})")


def windows(rel):
    proof = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    out = []
    for i, r in enumerate(proof["records"]):
        out.append(dict(
            id="node115-foundation-paramtype-display-{:x}".format(r["start"]),
            label=LABEL.format(r["start"]),
            component="foundation", target="node115", start=r["start"], end=r["end"],
            target_body_sha256=r["target_body_sha256"],
            source=dict(path=f"{rel}/bodies.bin", encoding="binary", offset=0, length=r["end"] - r["start"],
                        body_sha256=r["source_body_sha256"]),
            source_kind="published-crate rebuild", dependency="vendored-crates",
            boundary_basis="Complete #115 .eh_frame FDE and post-ThinLTO STT_FUNC of equal length; callees compared",
            evidence=f"{rel}/records.json",
            relocations=dict(path=f"{rel}/records.json", pointer=["records", i, "relocations"])))
    return out


def main():
    rel = HERE.relative_to(ROOT).as_posix()
    found = windows(rel)
    (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=found), separators=(",", ":")) + "\n", encoding="utf-8")
    path = ROOT / "research/byte-windows.json"
    index = json.loads(path.read_text(encoding="utf-8"))
    index["shards"] = sorted({*index["shards"], SHARD})
    for name in ("bodies.bin", "records.json"):
        index["evidence_sha256"][f"{rel}/{name}"] = hashlib.sha256((HERE / name).read_bytes()).hexdigest()
    path.write_text(json.dumps(index, separators=(",", ":")) + "\n", encoding="utf-8")
    print("registered", len(found), "in", SHARD)


if __name__ == "__main__":
    main()
