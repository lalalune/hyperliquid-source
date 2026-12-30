"""Check node #115 matched quantity root collapse."""
from hashlib import sha256
from pathlib import Path
import re

from elf_index import unwind_index
from fde_extents import eh_frame_records

data = Path("artifacts/node/115/hl-node").read_bytes()
assert sha256(data).hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sections, _ = unwind_index(data)
_, entries = eh_frame_records(data, sections)
owners = (0x35B00B0,)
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
    0x35B0397: (0x35B0327, 1),
    0x35B03A9: (0x35B080C, 4),
    0x35B080F: (0x35B0327, 4),
    0x35B0827: (0x35B08D4, 4),
    0x35B0834: (0x35B08E1, 4),
    0x35B0860: (0x64DF4A0, 4),
    0x35B0869: (0x35B0327, 4),
}


def check(reader):
    for address, expected in rows.items():
        assert reader(address, len(expected)) == expected, hex(address)
    for site, (target, width) in targets.items():
        ins = rows[site]
        assert site + len(ins) + int.from_bytes(ins[-width:], "little", signed=True) == target


assert row_lines_211_2004 == len(rows) == 28
check(read)
controls = (0x35B0396, 0x35B080E, 0x35B083F, 0x35B0848, 0x35B0854, 0x35B085B)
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
