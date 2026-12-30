"""Check node #115 quantity two-tree match."""
from hashlib import sha256
from pathlib import Path
import re

from elf_index import unwind_index
from fde_extents import eh_frame_records

data = Path("artifacts/node/115/hl-node").read_bytes()
assert sha256(data).hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sections, _ = unwind_index(data)
_, entries = eh_frame_records(data, sections)
owners = (0x3CE8DF0, 0x3877D60, 0x35B6600)
assert all(any(entry["start"] == owner for entry in entries) for owner in owners)

by_name = {section["name"]: section for section in sections}


def read(va, size):
    for name in (".text", ".rodata"):
        section = by_name[name]
        delta = va - section["address"]
        if 0 <= delta <= section["size"] - size:
            start = section["offset"] + delta
            return data[start:start + size]
    raise AssertionError(hex(va))


row_pattern = re.compile(r"^\s*([a-f0-9]+):\t([a-f0-9 ]+)\s+\t")
rows = {}
row_lines_211_2004 = 0
for line in Path(__file__).with_name("windows.txt").read_text().splitlines():
    match = row_pattern.match(line)
    if match:
        row_lines_211_2004 += 1
        rows[int(match[1], 16)] = bytes.fromhex(match[2])

targets = {
    0x3CE9016: (0x3877D60, 4),
    0x3CE9020: (0x3CE9010, 1),
    0x3877D8E: (0x3877F7A, 4),
    0x3877E35: (0x3877F17, 4),
    0x3877E4E: (0x3877DEF, 1),
    0x3877F40: (0x35B6600, 4),
}


def check(reader):
    for address, expected in rows.items():
        assert reader(address, len(expected)) == expected, hex(address)
    for site, (target, width) in targets.items():
        ins = rows[site]
        assert site + len(ins) + int.from_bytes(ins[-width:], "little", signed=True) == target


assert row_lines_211_2004 == len(rows) == 101
check(read)
controls = (0x3CE9017, 0x3877DA1, 0x3877DEA, 0x3877E37, 0x3877F1D, 0x3877F41)
for bad in controls:
    def corrupt(address, size):
        raw = bytearray(read(address, size))
        if address <= bad < address + size:
            raw[bad - address] ^= 1
        return raw
    try:
        check(corrupt)
    except AssertionError:
        continue
    raise AssertionError(f"mutation at {bad:#x} was accepted")
print(f"{len(rows)} instructions, {len(targets)} relative targets, {len(controls)} corruption controls")
