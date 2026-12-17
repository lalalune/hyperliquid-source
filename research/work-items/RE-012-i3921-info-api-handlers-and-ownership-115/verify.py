#!/usr/bin/env python3
"""Verify RE-012-i3921-info-api-handlers-and-ownership-115 directly against node #115 ELF."""

from __future__ import annotations

import copy
import hashlib
import json
import struct
import sys
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
RECORDS_PATH = PACKET_DIR / "records.json"
FDE_INDEX = REPO_ROOT / "work" / "index" / "node-115-fde.tsv"


def parse_pt_load(elf: bytes) -> list[tuple[int, int, int]]:
    e_phoff = struct.unpack_from("<Q", elf, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", elf, 54)
    segs: list[tuple[int, int, int]] = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        pt, _pf, po, pv, _pp, pfs, _pms, _pa = struct.unpack_from("<IIQQQQQQ", elf, off)
        if pt == 1:
            segs.append((pv, pv + pfs, po))
    return segs


def read_va(elf: bytes, segs: list[tuple[int, int, int]], va: int, length: int) -> bytes:
    for start, end, file_off in segs:
        if start <= va and va + length <= end:
            pos = file_off + (va - start)
            return elf[pos : pos + length]
    raise ValueError(f"VA {hex(va)} len {length} outside PT_LOAD segments")


def load_fde_map() -> dict[int, tuple[int, int]]:
    if not FDE_INDEX.is_file():
        raise FileNotFoundError(f"Missing FDE index: {FDE_INDEX} (run `make fde-index`)")
    out: dict[int, tuple[int, int]] = {}
    for line in FDE_INDEX.read_text().splitlines()[1:]:
        parts = line.split("\t")
        out[int(parts[0], 16)] = (int(parts[1], 16), int(parts[2]))
    return out


def verify_records(records: dict, elf: bytes, segs: list[tuple[int, int, int]], fdes: dict[int, tuple[int, int]]) -> None:
    expected_sha = records["target"]["sha256"]
    actual_sha = hashlib.sha256(elf).hexdigest()
    if actual_sha != expected_sha:
        raise ValueError(f"Target SHA-256 mismatch: got {actual_sha}, expected {expected_sha}")

    for fde in records["fdes"]:
        s = int(fde["start"], 16)
        e = int(fde["end"], 16)
        sz = int(fde["size"])
        if s not in fdes or fdes[s] != (e, sz):
            raise ValueError(f"FDE {fde['name']} bounds mismatch for {fde['start']}")

    for anchor in records["instruction_anchors"]:
        va = int(anchor["va"], 16)
        expected = bytes.fromhex(anchor["expected_hex"])
        actual = read_va(elf, segs, va, len(expected))
        if actual != expected:
            raise ValueError(
                f"Anchor {anchor['name']} at {anchor['va']} mismatch: got {actual.hex()}, expected {expected.hex()}"
            )

    if len(records["ownership_triage"]) != 3:
        raise ValueError("Expected 3 ownership_triage records")
    for item in records["ownership_triage"]:
        for va_str in item["evidence_fdes"]:
            if int(va_str, 16) not in fdes:
                raise ValueError(f"Triage FDE {va_str} missing from node-115-fde.tsv")


def run_negative_controls(records: dict, elf: bytes, segs: list[tuple[int, int, int]], fdes: dict[int, tuple[int, int]]) -> None:
    def expect_fail(mutated: dict, label: str) -> None:
        try:
            verify_records(mutated, elf, segs, fdes)
        except ValueError:
            return
        raise AssertionError(f"{label} failed: corrupted record was accepted")

    nc1 = copy.deepcopy(records)
    nc1["instruction_anchors"][0]["expected_hex"] = "2f696e6670"
    expect_fail(nc1, "NC1")

    nc2 = copy.deepcopy(records)
    for a in nc2["instruction_anchors"]:
        if a["name"] == "rodata_not_from_localhost":
            a["expected_hex"] = "6f" + a["expected_hex"][2:]
    expect_fail(nc2, "NC2")

    nc3 = copy.deepcopy(records)
    nc3["fdes"][3]["size"] += 2
    expect_fail(nc3, "NC3")

    nc4 = copy.deepcopy(records)
    for a in nc4["instruction_anchors"]:
        if a["name"] == "rodata_rate_limiter_label":
            a["expected_hex"] = "69" + a["expected_hex"][2:]
    expect_fail(nc4, "NC4")


def main() -> int:
    records = json.loads(RECORDS_PATH.read_text())
    elf = (REPO_ROOT / records["target"]["path"]).read_bytes()
    segs = parse_pt_load(elf)
    fdes = load_fde_map()
    verify_records(records, elf, segs, fdes)
    run_negative_controls(records, elf, segs, fdes)
    print(
        f"OK: RE-012-i3921-info-api-handlers-and-ownership-115 verified "
        f"{len(records['fdes'])} FDEs, {len(records['instruction_anchors'])} anchors, "
        f"{len(records['ownership_triage'])} triage verdicts, and "
        f"{len(records['negative_controls'])} negative controls against node #115."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
