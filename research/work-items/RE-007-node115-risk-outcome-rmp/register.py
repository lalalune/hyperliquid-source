"""Idempotently register the compared windows of this packet in the byte registry.

Run from the repository root of a checkout that contains this packet. Writes the windows to
the packet shard under research/byte-windows/, adds the shard and the evidence digests to
research/byte-windows.json and the crate to the implementation paths of the component in
research/components.json. It never changes a gate. Generated catalogue files are refreshed
by make catalogue.
"""
import hashlib
import json
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = Path.cwd()
REL = PACKET.relative_to(ROOT.resolve()).as_posix()


def main():
    doc = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
    config = json.loads((PACKET / "packet.json").read_text(encoding="utf-8"))
    registry_path = ROOT / "research" / "byte-windows.json"
    registry = json.loads(registry_path.read_text(encoding="utf-8"))
    for name in ("records.json", "bodies.bin"):
        registry["evidence_sha256"][REL + "/" + name] = hashlib.sha256((PACKET / name).read_bytes()).hexdigest()
    ours = set(r["id"] for r in doc["records"])
    others = list(registry["windows"])
    for name in registry["shards"]:
        if name != config["shard"] and (ROOT / name).exists():
            others += json.loads((ROOT / name).read_text(encoding="utf-8"))["windows"]
    others = [w for w in others if w["id"] not in ours]
    windows = []
    for index, record in enumerate(doc["records"]):
        for other in others:
            if other["target"] == "node115" and other["start"] < record["end"] and record["start"] < other["end"]:
                raise SystemExit("%s overlaps registered window %s" % (record["id"], other["id"]))
        if record["relocations"] is None:
            raise SystemExit("%s: not aligned" % record["id"])
        kind = record["role"].split(" serde-derived")[0]
        windows.append(dict(
            id=record["id"], component=record["component"], target="node115",
            start=record["start"], end=record["end"],
            label="risk %s rmp-serde serialize (%#x)" % (kind, record["start"]),
            source_kind="first-party clean-room rebuild",
            target_body_sha256=record["target_body_sha256"],
            boundary_basis="Complete node 115 .eh_frame FDE extent; whole rustc 1.95.0 STT_FUNC body of "
                           + record["function"],
            evidence=REL + "/records.json",
            source=dict(path=REL + "/bodies.bin", encoding="binary", offset=record["source_offset"],
                        length=record["built_bytes"], body_sha256=record["source_body_sha256"]),
            relocations=dict(path=REL + "/records.json", pointer=["records", index, "relocations"]),
        ))
    windows.sort(key=lambda w: w["start"])
    shard = ROOT / config["shard"]
    shard.write_text(json.dumps(dict(schema_version=1, windows=windows), separators=(",", ":")) + "\n", encoding="utf-8")
    if config["shard"] not in registry["shards"]:
        registry["shards"].append(config["shard"])
    registry_path.write_text(json.dumps(registry, separators=(",", ":")) + "\n", encoding="utf-8")

    components_path = ROOT / "research" / "components.json"
    components = json.loads(components_path.read_text(encoding="utf-8"))
    rows = components["components"] if isinstance(components, dict) else components
    row = next(c for c in rows if c["id"] == doc["component"])
    if doc["crate"] not in row["implementation_paths"]:
        row["implementation_paths"].append(doc["crate"])
        components_path.write_text(json.dumps(components, indent=2) + "\n", encoding="utf-8")
    print("registered %d windows from %s in %s" % (len(doc["records"]), REL, config["shard"]))


if __name__ == "__main__":
    main()
