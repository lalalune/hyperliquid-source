"""Bind the variable-width fraction used by both checkpoint clock adapters."""
import hashlib
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import unwind_index
from fde_extents import eh_frame_records
from freeze_snapshot_115 import read_va


def main():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert hashlib.sha256(data).hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    sections, header = unwind_index(data)
    indexed = {(r["start"], r["fde"]) for r in header}
    extents = {(f["start"], f["end"]) for f in eh_frame_records(data, sections)[1]
               if (f["start"], f["fde"]) in indexed}
    assert (0x1624bc0, 0x1624e7b) in extents
    scanner = read_va(data, 0x1624bc0, 0x1624e7b - 0x1624bc0)
    assert hashlib.sha256(scanner).hexdigest() == "cc09e82461a45446d56a3c90ba99bc9ee34c3300348bf4b86afbfd7375565aed"

    def target(site, opcode):
        instruction = read_va(data, site, len(opcode) + 4)
        assert instruction.startswith(opcode)
        return site + len(instruction) + int.from_bytes(instruction[-4:], "little", signed=True)

    # Fixed kind 10 selects entry 6 after the interpreter subtracts four.
    assert read_va(data, 0x64057e8, 2) == bytes((5, 10))
    assert read_va(data, 0x1620d23, 3) == bytes.fromhex("8d48fc")
    table = target(0x1620d37, b"\x48\x8d\x15")
    assert table + struct.unpack("<i", read_va(data, table + 6 * 4, 4))[0] == 0x1620d47
    assert read_va(data, 0x1620d50, 4) == bytes.fromhex("807d002e")
    slot = target(0x1620d7b, b"\xff\x15")
    rela = next(s for s in sections if s["name"] == ".rela.dyn")
    records = struct.iter_unpack("<QQq", data[rela["offset"]:rela["offset"] + rela["size"]])
    assert [(info, addr) for offset, info, addr in records if offset == slot] == [(8, 0x1624bc0)]

    # The ninth digit completes the accumulator. Subsequent digits advance
    # the cursor, leaving the scaled value in RAX until the result store.
    assert read_va(data, 0x1624d51, 5) == bytes.fromhex("ba09000000")
    scale = target(0x1624d88, b"\x4c\x8d\x05")
    assert struct.unpack("<10Q", read_va(data, scale, 80)) == (0, *(10**i for i in reversed(range(9))))
    gate = read_va(data, 0x1624dbd, 13)
    assert gate == bytes.fromhex("4183c2c64d89d94183faf5767c")
    # ADD -58, CMP -11, JBE stops. Only U+0030..0039 continue.
    def continues(codepoint):
        return ((codepoint + gate[3] - 256) & 0xffffffff) > (0xffffff00 | gate[10])
    assert [i for i in range(0x110000) if continues(i)] == list(range(48, 58))
    assert read_va(data, 0x1624e4c, 11) == bytes.fromhex("48893748894f0848894710")
    print("Checkpoint fraction dispatch, scanner extent, 10 scales and ASCII digit gate verified")


if __name__ == "__main__":
    main()
