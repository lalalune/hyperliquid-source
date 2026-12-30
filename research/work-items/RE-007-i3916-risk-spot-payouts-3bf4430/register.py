#!/usr/bin/env python3
"""Write or verify the byte-window shard and registry pin for RE-007 #3916 (0x3bf4430)."""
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

SHARD_REL = "research/byte-windows/risk-spot-payouts-3bf4430-115.json"
REGISTRY_PATH = ROOT / "research/byte-windows.json"
BODIES_REL = "research/work-items/RE-007-i3916-risk-spot-payouts-3bf4430/bodies.bin"
RECORDS_REL = "research/work-items/RE-007-i3916-risk-spot-payouts-3bf4430/records.json"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_shard() -> dict:
    rec_doc = json.loads((ROOT / RECORDS_REL).read_text())
    rec = rec_doc["records"][0]
    return {
        "schema_version": 1,
        "windows": [
            {
                "id": rec["id"],
                "component": "risk",
                "target": "node115",
                "start": rec["start"],
                "end": rec["end"],
                "label": (
                    "SpotClearinghouse outcome payout collector and system-address covering guard: "
                    "resolve outcome and token descriptors in IndexMap, collect per-user payout pairs "
                    "via L1Map::from_par_iter, sum payout wei with saturating overflow_event, and "
                    "verify available wei via 0x3bf4950 (0x3bf4430)"
                ),
                "source_kind": "independent Rust rebuild",
                "target_body_sha256": rec["target_body_sha256"],
                "boundary_basis": "Complete node #115 .text FDE body (1,199 B) and whole rustc 1.95.0 function section",
                "evidence": RECORDS_REL,
                "source": {
                    "path": BODIES_REL,
                    "encoding": "binary",
                    "offset": 0,
                    "length": rec["size"],
                    "body_sha256": rec["body_sha256"],
                },
                "relocations": {
                    "path": RECORDS_REL,
                    "pointer": ["records", 0, "relocations"],
                },
                "unwind": rec["unwind"],
            }
        ],
    }


def check_no_overlaps(reg: dict, start: int, end: int) -> int:
    count = 0
    for sh in reg["shards"]:
        if sh == SHARD_REL:
            continue
        p = ROOT / sh
        txt = p.read_text() if p.exists() else subprocess.check_output(["git", "-C", str(ROOT), "show", f"HEAD:{sh}"], text=True)
        data = json.loads(txt)
        for w in data.get("windows", []):
            if w.get("target") == "node115":
                count += 1
                if w["start"] < end and w["end"] > start:
                    raise ValueError(f"overlap with {sh} ({w['id']} {hex(w['start'])}..{hex(w['end'])})")
    return count


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    if not (args.write or args.check):
        args.check = True

    shard_path = ROOT / SHARD_REL
    shard = build_shard()
    w = shard["windows"][0]
    target = uc.load_target()
    ur.validate_unwind_record(w["unwind"], w["start"], target)

    if args.write:
        shard_path.write_text(json.dumps(shard, indent=2) + "\n")
        reg = json.loads(REGISTRY_PATH.read_text())
        if SHARD_REL not in reg["shards"]:
            reg["shards"].append(SHARD_REL)
        pins = reg.setdefault("evidence_sha256", {})
        for rel in (SHARD_REL, BODIES_REL, RECORDS_REL):
            pins[rel] = sha256_file(ROOT / rel)
        REGISTRY_PATH.write_text(json.dumps(reg, separators=(",", ":")) + "\n")

    if args.check:
        if not shard_path.exists():
            raise ValueError(f"missing shard {SHARD_REL}")
        committed = json.loads(shard_path.read_text())
        if committed != shard:
            raise ValueError("committed shard differs from generated shard")
        reg = json.loads(REGISTRY_PATH.read_text())
        if SHARD_REL not in reg["shards"]:
            raise ValueError(f"{SHARD_REL} not registered in research/byte-windows.json")
        pins = reg.get("evidence_sha256", {})
        for rel in (SHARD_REL, BODIES_REL, RECORDS_REL):
            got = pins.get(rel)
            want = sha256_file(ROOT / rel)
            if got != want:
                raise ValueError(f"evidence_sha256 pin mismatch for {rel}: {got} != {want}")
        n_other = check_no_overlaps(reg, w["start"], w["end"])
        print(
            f"REGISTER CHECK OK: {SHARD_REL} (0x{w['start']:x}..0x{w['end']:x}, {w['source']['length']} B, "
            f"0 overlaps across {len(reg['shards'])} shards / {n_other} other node115 windows, "
            f"unwind={w['unwind']['result']} {w['unwind']['record']}, 3 evidence_sha256 pins verified)"
        )


if __name__ == "__main__":
    main()
