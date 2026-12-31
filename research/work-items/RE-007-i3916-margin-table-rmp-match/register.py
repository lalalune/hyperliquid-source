#!/usr/bin/env python3
"""Supersede all three MarginTable MessagePack Vec<u8> writer rows in
research/byte-windows/fp-risk.json preserving verbatim prior_candidate,
attach validated equal unwind records, and pin evidence digests in
research/byte-windows.json."""
import argparse
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc  # noqa: E402
import unwind_registry as ur  # noqa: E402
from vaults_registry_i3925 import overlaps, read_index, read_shard, upsert_windows  # noqa: E402

SHARD_REL = "research/byte-windows/fp-risk.json"
INDEX_REL = "research/byte-windows.json"
BOUNDARY_BASIS = (
    "Complete node #115 .eh_frame FDE matched to rustc 1.95.0 ThinLTO (-C debuginfo=2) "
    "post-LTO object from src/node115-risk-margin-table-serde; 26/26 four-byte RELA fields "
    "verified, 0 non-relocation diffs, equal FDE/LSDA unwind"
)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_entries():
    rel_dir = HERE.relative_to(ROOT).as_posix()
    body_rel = f"{rel_dir}/writer.bin"
    rec_rel = f"{rel_dir}/records.json"
    doc = json.loads((HERE / "records.json").read_bytes().decode("utf-8"))
    body_sha = sha256_file(HERE / "writer.bin")
    rec_sha = sha256_file(HERE / "records.json")
    assert body_sha == doc["source_body_sha256"], "writer.bin sha mismatch"

    shard_data = read_shard(SHARD_REL)
    by_id = {w["id"]: w for w in shard_data["windows"]}
    target = uc.load_target()

    windows = []
    for idx, rec in enumerate(doc["records"]):
        wid = rec["id"]
        assert wid in by_id, f"existing row missing from {SHARD_REL}: {wid}"
        existing = by_id[wid]
        # Preserve original unmatched row verbatim as prior_candidate (idempotent on rerun).
        prior = existing["prior_candidate"] if "prior_candidate" in existing else existing
        unwind_obj = {
            "result": rec["unwind"]["result"],
            "record": rec["unwind"]["record"],
            "fde_bytes": rec["unwind"]["fde_bytes"],
            "lsda_bytes": rec["unwind"]["lsda_bytes"],
            "evidence": rec_rel,
            "symbol": doc["symbol"],
        }
        ur.validate_unwind_record(unwind_obj, rec["start"], target)
        windows.append({
            "id": wid,
            "component": "risk",
            "target": "node115",
            "label": f"MarginTable MessagePack Vec<u8> writer ({rec['start']:#x})",
            "start": rec["start"],
            "end": rec["end"],
            "target_body_sha256": rec["target_body_sha256"],
            "source_kind": "first-party clean-room rebuild",
            "boundary_basis": BOUNDARY_BASIS,
            "evidence": rec_rel,
            "source": {
                "path": body_rel,
                "encoding": "binary",
                "offset": 0,
                "length": rec["length"],
                "body_sha256": body_sha,
            },
            "relocations": {
                "path": rec_rel,
                "pointer": ["records", idx, "relocations"],
            },
            "unwind": unwind_obj,
            "prior_candidate": prior,
        })
    pins = {body_rel: body_sha, rec_rel: rec_sha}
    return windows, pins


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true", help="Verify registered windows and pins without modifying files")
    args = ap.parse_args()

    windows, pins = build_entries()
    if args.check:
        shard_data = read_shard(SHARD_REL)
        by_id = {w["id"]: w for w in shard_data["windows"]}
        for w in windows:
            assert by_id.get(w["id"]) == w, f"registered row mismatch for {w['id']}"
        idx_data = read_index(ROOT / INDEX_REL)
        ev = idx_data.get("evidence_sha256", {})
        for k, v in pins.items():
            assert ev.get(k) == v, f"index pin mismatch for {k}"
        pairs = overlaps(ROOT / INDEX_REL)
        assert not pairs, f"registry overlaps detected: {pairs[:5]}"
        print(f"CHECK OK: verified {len(windows)} superseded windows {[hex(w['start']) for w in windows]} and 0 overlaps")
        return

    replaced, added = upsert_windows(windows, shard=SHARD_REL, evidence=pins, index=ROOT / INDEX_REL)
    assert replaced == 3 and added == 0, f"expected (replaced=3, added=0), got ({replaced}, {added})"
    pairs = overlaps(ROOT / INDEX_REL)
    assert not pairs, f"registry overlaps detected: {pairs[:5]}"
    print(f"REGISTERED OK: replaced={replaced} added={added} overlaps=0 windows={[hex(w['start']) for w in windows]}")


if __name__ == "__main__":
    main()
