#!/usr/bin/env python3
"""Register or verify the byte-window shard for RE-010 #3919 (0x448df70, 0x448ec10)."""
import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc  # noqa: E402
import unwind_registry as ur  # noqa: E402

PACKET_REL = "research/work-items/RE-010-i3919-exchange-outcome-template-448df70"
SHARD_REL = "research/byte-windows/exchange-outcome-template-448df70-115.json"
INDEX_REL = "research/byte-windows.json"


def sha256_file(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_shard_doc(records_doc):
    windows = []
    for i, fn in enumerate(records_doc["functions"]):
        windows.append(
            {
                "id": fn["id"],
                "label": fn["label"],
                "component": "exchange",
                "target": "node115",
                "start": fn["start"],
                "end": fn["end"],
                "target_body_sha256": fn["target_body_sha256"],
                "source": {
                    "path": f"{PACKET_REL}/bodies.bin",
                    "encoding": "binary",
                    "offset": fn["bodies_offset"],
                    "length": fn["length"],
                    "body_sha256": fn["compiled_body_sha256"],
                },
                "source_kind": "first-party clean-room rebuild",
                "boundary_basis": (
                    f"Complete node #115 .eh_frame FDE ({fn['start_hex']}..{fn['end_hex']}, "
                    f"{fn['length']} B); rustc 1.95.0 ThinLTO (opt-level=3, overflow-checks=true, "
                    f"codegen-units=16) with 0 non-relocation byte diffs across "
                    f"{fn['non_relocation_bytes']} non-relocation bytes, all "
                    f"{fn['relocation_count']} relocation destinations verified, and "
                    f".eh_frame/LSDA unwind parity ({fn['unwind']['result']})"
                ),
                "evidence": f"{PACKET_REL}/records.json",
                "relocations": {
                    "path": f"{PACKET_REL}/records.json",
                    "pointer": ["functions", i, "relocations"],
                },
                "unwind": fn["unwind"],
            }
        )
    return {"schema_version": 1, "windows": windows}


def check_overlaps(index_doc, our_windows):
    our_ranges = [(w["start"], w["end"], w["id"]) for w in our_windows]
    for w in index_doc.get("windows", []):
        if w.get("target") != "node115":
            continue
        s, e = w["start"], w["end"]
        for os_, oe, oid in our_ranges:
            if max(s, os_) < min(e, oe):
                raise ValueError(f"overlap with inline window {w.get('id')}: {s:#x}..{e:#x} vs {oid}")
    for shard_rel in index_doc.get("shards", []):
        if shard_rel == SHARD_REL:
            continue
        sp = ROOT / shard_rel
        if sp.is_file():
            sdoc = json.loads(sp.read_text(encoding="utf-8"))
        else:
            raw = subprocess.check_output(
                ["git", "-C", str(ROOT), "show", f"HEAD:{shard_rel}"],
                text=True,
            )
            sdoc = json.loads(raw)
        for w in sdoc.get("windows", []):
            if w.get("target") != "node115":
                continue
            s, e = w["start"], w["end"]
            for os_, oe, oid in our_ranges:
                if max(s, os_) < min(e, oe):
                    raise ValueError(f"overlap with {shard_rel} ({w.get('id')}): {s:#x}..{e:#x} vs {oid}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    if not (args.write or args.check):
        args.check = True

    records_path = HERE / "records.json"
    bodies_path = HERE / "bodies.bin"
    shard_path = ROOT / SHARD_REL
    index_path = ROOT / INDEX_REL

    records_doc = json.loads(records_path.read_text(encoding="utf-8"))
    want_shard = build_shard_doc(records_doc)
    bodies_sha = sha256_file(bodies_path)
    records_sha = sha256_file(records_path)

    uc_target = uc.load_target()
    for w in want_shard["windows"]:
        ur.validate_unwind_record(w["unwind"], w["start"], uc_target)

    if args.write:
        shard_path.write_text(json.dumps(want_shard, indent=2) + "\n", encoding="utf-8", newline="\n")
        index_doc = json.loads(index_path.read_text(encoding="utf-8"))
        check_overlaps(index_doc, want_shard["windows"])
        shards = list(index_doc.get("shards", []))
        if SHARD_REL not in shards:
            shards.append(SHARD_REL)
            shards.sort()
            index_doc["shards"] = shards
        ev = dict(index_doc.get("evidence_sha256", {}))
        ev[SHARD_REL] = sha256_file(shard_path)
        ev[f"{PACKET_REL}/bodies.bin"] = bodies_sha
        ev[f"{PACKET_REL}/records.json"] = records_sha
        index_doc["evidence_sha256"] = dict(sorted(ev.items()))
        index_path.write_text(
            json.dumps(index_doc, separators=(",", ":")) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        print(f"wrote: {SHARD_REL} and updated {INDEX_REL}", flush=True)

    if args.check:
        got_shard = json.loads(shard_path.read_text(encoding="utf-8"))
        if got_shard != want_shard:
            raise ValueError(f"{SHARD_REL} differs from records.json")
        index_doc = json.loads(index_path.read_text(encoding="utf-8"))
        if SHARD_REL not in index_doc.get("shards", []):
            raise ValueError(f"{SHARD_REL} missing from {INDEX_REL} shards")
        ev = index_doc.get("evidence_sha256", {})
        if ev.get(SHARD_REL) != sha256_file(shard_path):
            raise ValueError("shard evidence_sha256 mismatch in index")
        if ev.get(f"{PACKET_REL}/bodies.bin") != bodies_sha:
            raise ValueError("bodies.bin evidence_sha256 mismatch in index")
        if ev.get(f"{PACKET_REL}/records.json") != records_sha:
            raise ValueError("records.json evidence_sha256 mismatch in index")
        check_overlaps(index_doc, got_shard["windows"])
        print(
            f"register-check: PASS ({len(got_shard['windows'])} windows, 0 overlaps, "
            f"2/2 unwinds valid, evidence_sha256 pinned)",
            flush=True,
        )


if __name__ == "__main__":
    main()
