#!/usr/bin/env python3
"""Idempotently register this packet's compared windows in the byte registry.

Run from the repository root of a checkout that contains this packet. Adds the
windows and evidence digests to research/byte-windows.json and the crate to
the component's implementation paths in research/components.json. It never
changes a gate. Generated catalogue files are refreshed by `make catalogue`.
"""
import hashlib
import json
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = Path.cwd()
REL = PACKET.relative_to(ROOT.resolve()).as_posix()


# Registered by RE-001-node115-exact-copy-registration from matching rayon-core bodies (#11355).
SUPERSEDED = {"node115-risk-mark-collect-cross-exec-2a15d80", "node115-risk-mark-collect-cold-exec-2a17750"}


def main():
    doc = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
    registry_path = ROOT / "research" / "byte-windows.json"
    registry = json.loads(registry_path.read_text(encoding="utf-8"))
    for name in ("records.json", "bodies.bin"):
        registry["evidence_sha256"][f"{REL}/{name}"] = hashlib.sha256((PACKET / name).read_bytes()).hexdigest()
    # An aligned fold and join now retain these original extents as prior candidates.
    # Leave existing IDs and their dependency attributions in place on replay.
    windows = list(registry["windows"])
    present = {w["id"] for w in windows}
    for index, record in enumerate(doc["records"]):
        if record["id"] in SUPERSEDED or record["id"] in present:
            continue
        aligned = record["relocations"] is not None
        for other in windows:
            if other["target"] == "node115" and other["start"] < record["end"] and record["start"] < other["end"]:
                raise SystemExit(f"{record['id']} overlaps registered window {other['id']}")
        window = {
            "id": record["id"], "component": record["component"], "target": "node115",
            "start": record["start"], "end": record["end"],
            "label": f"{record['role']} ({record['start']:#x})",
            "source_kind": "first-party clean-room rebuild",
            "target_body_sha256": record["target_body_sha256"],
            "boundary_basis": "Complete node #115 .eh_frame FDE extent; whole rustc 1.95.0 STT_FUNC body of "
                              + record["function"],
            "evidence": f"{REL}/records.json",
            "source": {"path": f"{REL}/bodies.bin", "encoding": "binary",
                       "offset": record["source_offset"], "length": record["built_bytes"],
                       "body_sha256": record["source_body_sha256"]},
        }
        if record.get("dependency"):
            window["dependency"] = record["dependency"]
        if aligned:
            window["relocations"] = {"path": f"{REL}/records.json", "pointer": ["records", index, "relocations"]}
        else:
            window["comparison_mode"] = "extent-mismatch"
        windows.append(window)
    added = len(windows) - len(registry["windows"])
    registry["windows"] = windows
    registry_path.write_text(json.dumps(registry, separators=(",", ":")) + "\n", encoding="utf-8")

    components_path = ROOT / "research" / "components.json"
    components = json.loads(components_path.read_text(encoding="utf-8"))
    rows = components["components"] if isinstance(components, dict) else components
    row = next(c for c in rows if c["id"] == doc["component"])
    if doc["crate"] not in row["implementation_paths"]:
        row["implementation_paths"].append(doc["crate"])
        components_path.write_text(json.dumps(components, indent=2) + "\n", encoding="utf-8")
    print(f"registered {added} new windows from {REL}")


if __name__ == "__main__":
    main()
