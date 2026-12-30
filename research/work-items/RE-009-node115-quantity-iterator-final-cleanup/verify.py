"""Check node #115 quantity iterator final cleanup."""
from hashlib import sha256
from pathlib import Path
import re

from elf_index import unwind_index
from fde_extents import eh_frame_records

data = Path("artifacts/node/115/hl-node").read_bytes()
assert sha256(data).hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sections, _ = unwind_index(data)
_, entries = eh_frame_records(data, sections)
owners = (0x51DA3A0,)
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
row_lines_216_2234 = 0
for line in Path(__file__).with_name("windows.txt").read_text().splitlines():
    match = row_pattern.match(line)
    if match:
        row_lines_216_2234 += 1
        rows[int(match[1], 16)] = bytes.fromhex(match[2])

targets = {
    0x51DA3B5: (0x51DA449, 4),
    0x51DA463: (0x51DA4D2, 1),
    0x51DA468: (0x51DA66C, 4),
    0x51DA47E: (0x51DA4B6, 1),
    0x51DA486: (0x64DF4A0, 4),
    0x51DA4B4: (0x51DA490, 1),
    0x51DA4CC: (0x64DF4A0, 4),
}


def check(reader):
    for address, expected in rows.items():
        assert reader(address, len(expected)) == expected, hex(address)
    for site, (target, width) in targets.items():
        ins = rows[site]
        assert site + len(ins) + int.from_bytes(ins[-width:], "little", signed=True) == target


assert row_lines_216_2234 == len(rows) == 50
check(read)
controls = (0x51DA3B5, 0x51DA45A, 0x51DA463, 0x51DA482, 0x51DA49C, 0x51DA4CD)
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
