#!/usr/bin/env python3
"""Verify RE-011-i3917-bridge2-state-machine-115 directly against node #115 ELF."""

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
        s = int(parts[0], 16)
        e = int(parts[1], 16)
        sz = int(parts[2])
        out[s] = (e, sz)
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
        if s not in fdes:
            raise ValueError(f"FDE start {fde['start']} ({fde['name']}) not in node-115-fde.tsv")
        actual_end, actual_sz = fdes[s]
        if actual_end != e or actual_sz != sz:
            raise ValueError(
                f"FDE {fde['name']} bounds mismatch: got {hex(actual_end)} ({actual_sz}), "
                f"expected {fde['end']} ({sz})"
            )

    for anchor in records["instruction_anchors"]:
        va = int(anchor["va"], 16)
        expected = bytes.fromhex(anchor["expected_hex"])
        actual = read_va(elf, segs, va, len(expected))
        if actual != expected:
            raise ValueError(
                f"Anchor {anchor['name']} at {anchor['va']} mismatch: "
                f"got {actual.hex()}, expected {expected.hex()}"
            )


def run_negative_controls(records: dict, elf: bytes, segs: list[tuple[int, int, int]], fdes: dict[int, tuple[int, int]]) -> None:
    # NC1: corrupt quorum multiplier byte (03 -> 04)
    nc1 = copy.deepcopy(records)
    nc1["instruction_anchors"][0]["expected_hex"] = nc1["instruction_anchors"][0]["expected_hex"].replace("ba03000000", "ba04000000", 1)
    try:
        verify_records(nc1, elf, segs, fdes)
    except ValueError:
        pass
    else:
        raise AssertionError("NC1 failed: corrupted quorum multiplier was accepted")

    # NC2: corrupt withdrawal amount cap byte
    nc2 = copy.deepcopy(records)
    for a in nc2["instruction_anchors"]:
        if a["name"] == "sign_withdrawal_amount_cap":
            a["expected_hex"] = "48b9cccccccccccccc0d4939cd"
    try:
        verify_records(nc2, elf, segs, fdes)
    except ValueError:
        pass
    else:
        raise AssertionError("NC2 failed: corrupted amount cap was accepted")

    # NC3: corrupt error discriminant 0x12e -> 0x12f
    nc3 = copy.deepcopy(records)
    for a in nc3["instruction_anchors"]:
        if a["name"] == "sign_valset_err_12e":
            a["expected_hex"] = "66c7032f01"
    try:
        verify_records(nc3, elf, segs, fdes)
    except ValueError:
        pass
    else:
        raise AssertionError("NC3 failed: corrupted error discriminant was accepted")

    # NC4: corrupt FDE end address
    nc4 = copy.deepcopy(records)
    nc4["fdes"][0]["size"] += 1
    try:
        verify_records(nc4, elf, segs, fdes)
    except ValueError:
        pass
    else:
        raise AssertionError("NC4 failed: corrupted FDE bounds were accepted")


def main() -> int:
    records = json.loads(RECORDS_PATH.read_text())
    target_path = REPO_ROOT / records["target"]["path"]
    elf = target_path.read_bytes()
    segs = parse_pt_load(elf)
    fdes = load_fde_map()

    verify_records(records, elf, segs, fdes)
    run_negative_controls(records, elf, segs, fdes)

    print(
        f"OK: RE-011-i3917-bridge2-state-machine-115 verified "
        f"{len(records['fdes'])} FDEs, {len(records['instruction_anchors'])} instruction anchors, "
        f"and {len(records['negative_controls'])} negative controls against node #115."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
