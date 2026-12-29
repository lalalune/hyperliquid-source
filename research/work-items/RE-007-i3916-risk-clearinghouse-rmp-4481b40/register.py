#!/usr/bin/env python3
"""Write and check the byte-window shard for RE-007-i3916-risk-clearinghouse-rmp-4481b40."""
import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
REL = "research/work-items/RE-007-i3916-risk-clearinghouse-rmp-4481b40"
SHARD_REL = "research/byte-windows/risk-clearinghouse-rmp-4481b40-115.json"
SHARD_PATH = ROOT / SHARD_REL
INDEX_PATH = ROOT / "research/byte-windows.json"
EVIDENCE_FILES = (
    f"{REL}/bodies.bin",
    f"{REL}/records.json",
    f"{REL}/harness/src/main.rs",
)

sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc  # noqa: E402
import unwind_registry as ur  # noqa: E402


def sha256_file(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_shard_doc():
    records = json.loads((HERE / "records.json").read_text())
    windows = []
    for rec in records["windows"]:
        plain_relocs = [
            {k: r[k] for k in ("offset", "kind", "width", "addend")}
            for r in rec["relocations"]
        ]
        windows.append(
            {
                "id": rec["id"],
                "label": rec["label"],
                "component": "risk",
                "target": "node115",
                "start": rec["start"],
                "end": rec["end"],
                "target_body_sha256": rec["target_body_sha256"],
                "source": {
                    "path": f"{REL}/bodies.bin",
                    "encoding": "binary",
                    "offset": rec["body_offset"],
                    "length": rec["size"],
                    "body_sha256": rec["body_sha256"],
                },
                "source_kind": "clean-room rebuild",
                "boundary_basis": (
                    f"Complete node #115 .text FDE ({rec['start_va']}..{rec['end_va']}, {rec['size']} B); "
                    f"independent clean-room Rust rebuild (rustc 1.95.0, opt-level 3, overflow-checks true, "
                    f"codegen-units 16, ThinLTO) with {rec['reloc_count']} unlinked ELF RELA slots and "
                    f"0 non-relocation byte diffs ({rec['equal_non_reloc_bytes']}/{rec['non_reloc_bytes']} equal); "
                    f".eh_frame unwind {rec['unwind']['result']} (FDE {rec['unwind']['fde_bytes']} B, "
                    f"LSDA {rec['unwind']['lsda_bytes']} B, digest {rec['unwind']['record']})"
                ),
                "evidence": f"{REL}/records.json",
                "relocations": plain_relocs,
                "unwind": rec["unwind"],
            }
        )
    return {"schema_version": 1, "windows": windows}


def check_no_overlaps(idx, shard_doc):
    mine = [(w["start"], w["end"]) for w in shard_doc["windows"]]
    for sh in idx["shards"]:
        if sh == SHARD_REL:
            continue
        p = ROOT / sh
        if p.exists():
            d = json.loads(p.read_text())
        else:
            d = json.loads(
                subprocess.check_output(
                    ["git", "-C", str(ROOT), "show", f"HEAD:{sh}"], text=True
                )
            )
        for w in d.get("windows", []):
            s = int(w["start"], 16) if isinstance(w["start"], str) else w["start"]
            e = int(w["end"], 16) if isinstance(w["end"], str) else w["end"]
            for ms, me in mine:
                if s < me and ms < e:
                    raise AssertionError(
                        f"overlap between {ms:#x}..{me:#x} and {sh} {s:#x}..{e:#x}"
                    )


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    if not (args.write or args.check):
        args.check = True

    want_shard = build_shard_doc()
    want_shard_text = json.dumps(want_shard, separators=(",", ":")) + "\n"

    if args.write:
        SHARD_PATH.write_text(want_shard_text)
        idx = json.loads(INDEX_PATH.read_text())
        if SHARD_REL not in idx["shards"]:
            idx["shards"].append(SHARD_REL)
        ev = idx.setdefault("evidence_sha256", {})
        for rel in EVIDENCE_FILES:
            ev[rel] = sha256_file(ROOT / rel)
        INDEX_PATH.write_text(json.dumps(idx, separators=(",", ":")) + "\n")
        print(f"REGISTER WRITE PASS: {SHARD_REL} ({len(want_shard['windows'])} windows)")

    if args.check:
        if not SHARD_PATH.exists():
            raise AssertionError(f"missing shard {SHARD_REL}")
        got_shard = json.loads(SHARD_PATH.read_text())
        if got_shard != want_shard:
            raise AssertionError("committed shard disagrees with records.json")
        idx = json.loads(INDEX_PATH.read_text())
        if SHARD_REL not in idx["shards"]:
            raise AssertionError(f"{SHARD_REL} not listed in research/byte-windows.json")
        ev = idx.get("evidence_sha256", {})
        for rel in EVIDENCE_FILES:
            want_h = sha256_file(ROOT / rel)
            if ev.get(rel) != want_h:
                raise AssertionError(f"evidence_sha256 mismatch for {rel}")
        target_uc = uc.load_target()
        for w in got_shard["windows"]:
            ur.validate_unwind_record(w["unwind"], w["start"], target_uc)
        check_no_overlaps(idx, got_shard)
        print(
            f"REGISTER CHECK PASS: {SHARD_REL} registered, 3 evidence_sha256 pins verified, "
            f"2 unwind records validated, 0 overlaps across {len(idx['shards'])} shards"
        )


if __name__ == "__main__":
    main()
