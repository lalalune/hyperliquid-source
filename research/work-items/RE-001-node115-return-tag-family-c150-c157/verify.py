#!/usr/bin/env python3
"""Fail-closed, digest-bound verification of one node115 sibling-family packet."""
from pathlib import Path
import hashlib
import json
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import unwind_index
from fde_extents import eh_frame_records

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKET = Path(__file__).parent
OBJ = PACKET / "excerpts.objdump.txt"
ROWS = json.loads((PACKET / "records.json").read_text())


def objdump_bytes():
    rows = {}
    pattern = re.compile(r"^\s*([0-9a-f]+):\s*((?:[0-9a-f]{2}\s+)+)")
    for line in OBJ.read_text().splitlines():
        match = pattern.match(line)
        if match:
            rows[int(match.group(1), 16)] = bytes.fromhex(match.group(2))
    return rows


def main():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    if not (hashlib.sha256(data).hexdigest() == TARGET_SHA256):
        raise AssertionError("target digest mismatch")
    sections, header = unwind_index(data)
    _, fdes = eh_frame_records(data, sections)
    by_start = {(row["start"], row["end"]): row for row in fdes}
    header_by_start = {row["start"]: row["fde"] for row in header}
    rows = objdump_bytes()
    if not (len(ROWS) == 8):
        raise AssertionError()
    for record in ROWS:
        start, end, fde = (int(record[k], 16) for k in ("start", "end", "fde"))
        if not (by_start.get((start, end), {}).get("fde") == fde):
            raise AssertionError()
        if not (header_by_start.get(start) == fde):
            raise AssertionError()
        if not (rows.get(start) == bytes.fromhex("53")):
            raise AssertionError()
        if not (rows.get(start + 1) == bytes.fromhex("4883ec50")):
            raise AssertionError()
        if not (rows.get(end - 1) == bytes.fromhex("c3")):
            raise AssertionError()
        call_sites = [address for address, value in rows.items() if start <= address < end and value[:1] == bytes.fromhex("e8")]
        if not (len(call_sites) == 1):
            raise AssertionError()
        call = call_sites[0]
        displacement = int.from_bytes(rows[call][1:5], "little", signed=True)
        if not (call + 5 + displacement == int(record["call_target"], 16)):
            raise AssertionError()

    expected = {
        0x4D46870: (0x4D468DE, bytes.fromhex("48b80100000000000080"), 0x4D468E8, bytes.fromhex("488903")),
        0x4D46900: (0x4D4696A, bytes.fromhex("c7432400000000"), None, None),
        0x4D46980: (0x4D469EE, bytes.fromhex("48b80000000000000080"), 0x4D469F8, bytes.fromhex("488903")),
        0x4D46A10: (0x4D46A7E, bytes.fromhex("48c70302000000"), None, None),
        0x4D46C10: (0x4D46C88, bytes.fromhex("488903"), None, None),
    }
    for start, (address, value, store_address, store_value) in expected.items():
        if not (rows.get(address) == value):
            raise AssertionError()
        if store_address is not None:
            if not (rows.get(store_address) == store_value):
                raise AssertionError()
    for start in (0x4D46A90, 0x4D46B10, 0x4D46B90):
        start_row = next(record for record in ROWS if int(record["start"], 16) == start)
        end = int(start_row["end"], 16)
        body = [value for address, value in rows.items() if start <= address < end]
        if not (not any(value.startswith((bytes.fromhex("488903"), bytes.fromhex("48c703"), bytes.fromhex("c74324"))) for value in body)):
            raise AssertionError()
    # Negative controls: the int3 padding is outside each FDE and a shifted extent is absent.
    if not (rows.get(0x4D468F4) == bytes.fromhex("cc")):
        raise AssertionError()
    if not (rows.get(0x4D4697A) == bytes.fromhex("cc")):
        raise AssertionError()
    if not ((0x4D4686F, 0x4D468F4) not in by_start):
        raise AssertionError()
    print("verified 8 node115 sibling FDEs, call targets, terminal stores, and boundaries")


if __name__ == "__main__":
    main()
