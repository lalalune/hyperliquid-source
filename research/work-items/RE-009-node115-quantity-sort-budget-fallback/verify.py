"""Check node #115 quantity sort budget fallback."""
from hashlib import sha256
from pathlib import Path
import re

from elf_index import unwind_index
from fde_extents import eh_frame_records

data = Path("artifacts/node/115/hl-node").read_bytes()
assert sha256(data).hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sections, _ = unwind_index(data)
_, entries = eh_frame_records(data, sections)
owners = (0x4290A90, 0x3E73880, 0x43B4E60)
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


def parse_windows(text):
    pattern = re.compile(r"^\s*([a-f0-9]+):\t([a-f0-9 ]+)\s+\t")
    rows = {}
    for line in text.splitlines():
        match = pattern.match(line)
        if match:
            address = int(match[1], 16)
            if address in rows:
                raise AssertionError(f"duplicate windows.txt row at {address:#x}")
            rows[address] = bytes.fromhex(match[2])
    return rows


rows = parse_windows(Path(__file__).with_name("windows.txt").read_text())

targets = {
    0x4290AB3: (0x4290AD3, 1),
    0x4290AC9: (0x43B4E60, 4),
    0x4290AE3: (0x4290F13, 4),
    0x4290F2D: (0x3E73880, 4),
}


def check(reader):
    for address, expected in rows.items():
        assert reader(address, len(expected)) == expected, hex(address)
    for site, (target, width) in targets.items():
        ins = rows[site]
        assert site + len(ins) + int.from_bytes(ins[-width:], "little", signed=True) == target


assert len(rows) == 32
check(read)
controls = (0x4290AB2, 0x4290ACA, 0x4290AE3, 0x4290B58, 0x4290F21, 0x4290F2E)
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
