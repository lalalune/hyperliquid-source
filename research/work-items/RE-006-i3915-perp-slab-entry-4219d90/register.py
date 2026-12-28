#!/usr/bin/env python3
"""Register or check the Perp slab Entry<BookOrder> (0x4219d90) byte-window shard."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc  # noqa: E402
import unwind_registry as ur  # noqa: E402
from vaults_registry_i3925 import overlaps, read_index, read_shard  # noqa: E402

SHARD_REL = "research/byte-windows/orderbook-perp-slab-entry-4219d90-115.json"
INDEX_REL = "research/byte-windows.json"
RECORDS_REL = "research/work-items/RE-006-i3915-perp-slab-entry-4219d90/records.json"
BODIES_REL = "research/work-items/RE-006-i3915-perp-slab-entry-4219d90/bodies.bin"


def file_sha256(path: Path) -> str:
    return sha256(path.read_bytes()).hexdigest()


def build_entries():
    doc = json.loads((HERE / "records.json").read_bytes())
    (rec,) = doc["records"]
    body_sha = file_sha256(HERE / "bodies.bin")
    rec_sha = file_sha256(HERE / "records.json")
    assert body_sha == rec["source_body_sha256"], "bodies.bin sha mismatch"
    target = uc.load_target()
    unwind_obj = dict(rec["unwind"])
    ur.validate_unwind_record(unwind_obj, rec["start"], target)
    window = {
        "id": "node115-orderbook-perp-slab-entry-4219d90",
        "label": "serde derived Entry<BookOrder> reader over serde_json StrRead, Perp slab (0x4219d90)",
        "component": "orderbook",
        "target": "node115",
        "start": rec["start"],
        "end": rec["end"],
        "target_body_sha256": rec["target_body_sha256"],
        "source": {
            "path": BODIES_REL,
            "encoding": "binary",
            "offset": rec["source_offset"],
            "length": rec["source_length"],
            "body_sha256": body_sha,
        },
        "source_kind": "Rust 1.95.0 ThinLTO clean-room rebuild (unlinked object)",
        "boundary_basis": (
            "Complete .eh_frame .text FDE (939 B, LSDA 0x332b90), equal unwind record, "
            "and 0 non-relocation byte differences across 831/831 fixed bytes (27 unlinked RELA fields)"
        ),
        "evidence": RECORDS_REL,
        "relocations": {
            "path": RECORDS_REL,
            "pointer": ["records", 0, "relocations"],
        },
        "unwind": unwind_obj,
    }
    pins = {BODIES_REL: body_sha, RECORDS_REL: rec_sha}
    return [window], pins


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Verify shard, index pins, and zero overlaps")
    args = parser.parse_args()

    windows, pins = build_entries()
    shard_path = ROOT / SHARD_REL
    index_path = ROOT / INDEX_REL
    shard_doc = {"schema_version": 1, "windows": windows}
    shard_text = json.dumps(shard_doc, indent=2) + "\n"

    if not args.check:
        shard_path.write_text(shard_text)
        idx_data = read_index(index_path)
        if SHARD_REL not in idx_data["shards"]:
            idx_data["shards"].append(SHARD_REL)
        ev = idx_data["evidence_sha256"]
        ev[SHARD_REL] = file_sha256(shard_path)
        for k, v in pins.items():
            ev[k] = v
        index_path.write_text(json.dumps(idx_data, separators=(",", ":")) + "\n")
        pairs = overlaps(index_path)
        assert not pairs, f"registry overlaps detected: {pairs[:5]}"
        print(f"Registered {SHARD_REL}: 1 window (0x{windows[0]['start']:x}..0x{windows[0]['end']:x}, 939 B), 0 overlaps")
        return

    shard_data = read_shard(SHARD_REL)
    by_id = {w["id"]: w for w in shard_data["windows"]}
    for w in windows:
        assert by_id.get(w["id"]) == w, f"registered row mismatch for {w['id']}"
    idx_data = read_index(index_path)
    assert SHARD_REL in idx_data.get("shards", []), f"{SHARD_REL} missing from index shards"
    ev = idx_data.get("evidence_sha256", {})
    for k, v in pins.items():
        assert ev.get(k) == v, f"index pin mismatch for {k}"
    assert ev.get(SHARD_REL) == file_sha256(shard_path), f"index pin mismatch for {SHARD_REL}"
    pairs = overlaps(index_path)
    assert not pairs, f"registry overlaps detected: {pairs[:5]}"
    print(f"Registry check PASS: {SHARD_REL} (0x{windows[0]['start']:x}..0x{windows[0]['end']:x}, 939 B, 0 overlaps)")


if __name__ == "__main__":
    main()
