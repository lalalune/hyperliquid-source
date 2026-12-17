"""Verify selected #115 date visitor, item array, parser and packed-date constructor."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from freeze_snapshot_115 import read_va, relative_relocations
from elf_index import unwind_index
from fde_extents import eh_frame_records

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BOUNDS = [(0x44EBBB0, 0x44EBD04), (0x1620BE0, 0x1621728), (0x1627430, 0x1627AF5)]


def main():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert sha256(data).hexdigest() == DIGEST
    sections, header = unwind_index(data)
    _, records = eh_frame_records(data, sections)
    indexed = {(r["start"], r["fde"]) for r in header}
    extents = {(r["start"], r["end"]) for r in records if (r["start"], r["fde"]) in indexed}
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    actual = {}
    for lo, hi in BOUNDS:
        assert (lo, hi) in extents
        for i in md.disasm(read_va(data, lo, hi - lo), lo):
            actual[f"{i.address:x}"] = f"{i.mnemonic} {i.op_str}".rstrip()
    expected = json.loads(Path(__file__).with_name("instructions.json").read_text())
    assert all(actual.get(k) == v for k, v in expected.items())
    for key, counterexample in (("44ebcab", "nop"), ("1627745", "nop")):
        wrong = {**actual, key: counterexample}
        assert not all(wrong.get(k) == v for k, v in expected.items())
    rel = relative_relocations(data)
    assert rel[0x64E1B48] == 0x1627430
    item_lo, item_hi = 0x44EBC7E + 0x1F19802, 0x44EBC85 + 0x1F198BB
    assert (item_lo, item_hi) == (0x6405480, 0x6405540)
    tags = tuple(read_va(data, i, 2) for i in range(item_lo, item_hi, 24))
    assert tags == tuple(bytes.fromhex(s) for s in "0400 0200 0000 0406 0200 0000 0407 0200".split())
    for idx in (2, 5):
        addr = item_lo + 24 * idx
        assert read_va(data, rel[addr + 8], 1) == b"-"
        assert read_va(data, addr + 16, 8) == b"\x01" + b"\0" * 7
    print(f"Matched {len(expected)} instructions in 3 indexed extents, all 8 format items, 2 literal relocations, and the date constructor slot; 2 negative controls rejected.")


if __name__ == "__main__":
    main()
