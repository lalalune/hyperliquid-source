#!/usr/bin/env python3
"""Idempotently register this packet's windows in its own byte-window shard.

Run from the repository root. An extent that another packet already registered is skipped.
Writes research/byte-windows/dex-registry-l1map-filter-keys.json,
lists that shard and the evidence digests in research/byte-windows.json and adds the
crate to the component implementation paths. It never changes a gate.
"""
import glob
import hashlib
import json
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = Path.cwd()
REL = PACKET.relative_to(ROOT.resolve()).as_posix()
SHARD = "research/byte-windows/dex-registry-l1map-filter-keys.json"


def main():
    doc = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
    registry_path = ROOT / "research" / "byte-windows.json"
    registry = json.loads(registry_path.read_text(encoding="utf-8"))
    ours = {r["id"] for r in doc["records"]}
    others = list(registry["windows"])
    for path in sorted(glob.glob(str(ROOT / "research" / "byte-windows" / "*.json"))):
        if not path.endswith(SHARD):
            others += json.loads(Path(path).read_text(encoding="utf-8"))["windows"]
    others = [w for w in others if w["target"] == "node115" and w["id"] not in ours]
    windows = []
    for index, record in enumerate(doc["records"]):
        name, start, end = record["id"], record["start"], record["end"]
        if not record["relocation_qualified"] and not record["role"].startswith("unmatched same-extent candidate"):
            raise SystemExit(f"{name} does not match and is not labelled as an unmatched candidate")
        taken = [o["id"] for o in others if o["start"] < end and start < o["end"]]
        if taken:
            exact = [o for o in others if (o["start"], o["end"]) == (start, end)]
            if len(taken) != 1 or len(exact) != 1:
                raise SystemExit(f"{name} partly overlaps {taken}")
            print(f"already registered, no credit taken: {start:#x} as {taken[0]}")
            continue
        window = dict(
            id=name, component=record["component"], target="node115", start=start, end=end,
            label=record["role"] + f" ({start:#x})",
            source_kind="first-party clean-room rebuild",
            target_body_sha256=record["target_body_sha256"],
            boundary_basis="Complete node #115 .eh_frame FDE extent; whole rustc 1.95.0 STT_FUNC body of "
                           + record["function"],
            evidence=f"{REL}/records.json",
            source=dict(path=f"{REL}/bodies.bin", encoding="binary", offset=record["source_offset"],
                        length=record["built_bytes"], body_sha256=record["source_body_sha256"]),
            relocations=dict(path=f"{REL}/records.json", pointer=["records", index, "relocations"]))
        if record.get("dependency"):
            window["dependency"] = record["dependency"]
            window["source_kind"] = "upstream source instantiated by a clean-room type"
        windows.append(window)
    (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=windows), indent=1) + "\n", encoding="utf-8")
    for name in ("records.json", "bodies.bin"):
        registry["evidence_sha256"][f"{REL}/{name}"] = hashlib.sha256((PACKET / name).read_bytes()).hexdigest()
    if SHARD not in registry["shards"]:
        registry["shards"] = sorted([*registry["shards"], SHARD])
    registry_path.write_text(json.dumps(registry, separators=(",", ":")) + "\n", encoding="utf-8")

    components_path = ROOT / "research" / "components.json"
    components = json.loads(components_path.read_text(encoding="utf-8"))
    rows = components["components"] if isinstance(components, dict) else components
    row = next(c for c in rows if c["id"] == doc["component"])
    if doc["crate"] not in row["implementation_paths"]:
        row["implementation_paths"].append(doc["crate"])
        components_path.write_text(json.dumps(components, indent=2) + "\n", encoding="utf-8")
    total = sum(w["end"] - w["start"] for w in windows)
    print(f"registered {len(windows)} windows, {total} bytes, from {REL}")


if __name__ == "__main__":
    main()
