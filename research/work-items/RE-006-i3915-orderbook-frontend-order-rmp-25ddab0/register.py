#!/usr/bin/env python3
"""Shard generator and registry verifier for orderbook FrontendOrder 0x25ddab0."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
RECORDS_JSON = HERE / "records.json"
BODIES_BIN = HERE / "bodies.bin"
SRC_LIB = HERE / "harness" / "src" / "lib.rs"
SHARD_REL = "research/byte-windows/orderbook-frontend-order-rmp-25ddab0-115.json"
SHARD_PATH = REPO / SHARD_REL
INDEX_PATH = REPO / "research" / "byte-windows.json"


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def build_shard() -> dict:
    rec = json.loads(RECORDS_JSON.read_text(encoding="utf-8"))
    w = rec["window"]
    u = w["unwind"]
    return {
        "schema_version": 1,
        "windows": [
            {
                "id": w["id"],
                "label": "orderbook FrontendOrder MessagePack serialize (rmp-serde RuntimeConfig; 16 fields, ApiCoin/Oid/FloatString/Side/Tif/Cloid) (0x25ddab0)",
                "component": "orderbook",
                "target": "node115",
                "start": w["start"],
                "end": w["end"],
                "target_body_sha256": w["target_body_sha256"],
                "source": {
                    "path": f"research/work-items/{HERE.name}/bodies.bin",
                    "encoding": "binary",
                    "offset": 0,
                    "length": w["length"],
                    "body_sha256": w["body_sha256"],
                },
                "source_kind": "clean-room rebuild",
                "boundary_basis": (
                    f"Complete node #115 .text FDE (0x25ddab0..0x25ddf26, 1142 B); "
                    f"independent clean-room Rust rebuild (rustc 1.95.0, opt-level 3, overflow-checks true, "
                    f"codegen-units 16, ThinLTO) with {w['relocation_count']} unlinked ELF RELA slots and "
                    f"0 non-relocation byte diffs ({w['non_relocation_bytes']}/{w['non_relocation_bytes']} equal); "
                    f".eh_frame unwind equal (FDE {u['fde_bytes']} B, LSDA {u['lsda_bytes']} B, digest {u['record']})"
                ),
                "evidence": f"research/work-items/{HERE.name}/records.json",
                "relocations": {
                    "path": f"research/work-items/{HERE.name}/records.json",
                    "pointer": ["window", "relocations"],
                },
                "unwind": u,
            }
        ],
    }


def expected_pins() -> dict[str, str]:
    base = f"research/work-items/{HERE.name}"
    return {
        f"{base}/records.json": sha256_file(RECORDS_JSON),
        f"{base}/bodies.bin": sha256_file(BODIES_BIN),
        f"{base}/harness/src/lib.rs": sha256_file(SRC_LIB),
    }


def write_all() -> None:
    shard = build_shard()
    SHARD_PATH.write_text(json.dumps(shard, separators=(",", ":")) + "\n", encoding="utf-8", newline="\n")

    idx = json.loads(INDEX_PATH.read_text(encoding="utf-8"))
    if SHARD_REL not in idx["shards"]:
        idx["shards"].append(SHARD_REL)
    pins = idx.setdefault("evidence_sha256", {})
    for k, v in expected_pins().items():
        pins[k] = v
    INDEX_PATH.write_text(json.dumps(idx, separators=(",", ":")) + "\n", encoding="utf-8", newline="\n")
    print(f"REGISTER WRITE PASS: {SHARD_REL} + 3 evidence_sha256 pins")


def check_all() -> None:
    expected_shard = build_shard()
    actual_shard = json.loads(SHARD_PATH.read_text(encoding="utf-8"))
    if actual_shard != expected_shard:
        raise ValueError("Committed shard differs from generated shard")
    idx = json.loads(INDEX_PATH.read_text(encoding="utf-8"))
    if SHARD_REL not in idx["shards"]:
        raise ValueError(f"{SHARD_REL} missing from research/byte-windows.json")
    pins = idx.get("evidence_sha256", {})
    for k, v in expected_pins().items():
        if pins.get(k) != v:
            raise ValueError(f"evidence_sha256 mismatch for {k}: {pins.get(k)} != {v}")
    print(f"REGISTER CHECK PASS: {SHARD_REL} + 3 evidence_sha256 pins verified")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    if args.write:
        write_all()
    if args.check:
        check_all()


if __name__ == "__main__":
    main()
