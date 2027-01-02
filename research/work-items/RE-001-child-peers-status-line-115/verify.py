"""Resolve the wire key and framing instructions from the authenticated executable."""
import hashlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from freeze_snapshot_115 import fixed, read_va, rip_target

data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
if not (hashlib.sha256(data).hexdigest() == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'):
    raise AssertionError()
key = rip_target(data, 0x5a2ff82, bytes.fromhex('488d35'), 7)
fixed(data, 0x5a2ff89, 'ba02000000')
if not (read_va(data, key, 2) == b'Ip'):
    raise AssertionError()
if not (rip_target(data, 0x5a2ffd0, b'\xe8', 5) == 0x50a2ad0):
    raise AssertionError()
for address, instruction in ((0x50e7cd3, 'c6005b'), (0x50e7d22, 'c604302c'),
                             (0x50e7d47, 'c604305b'), (0x50e7db7, 'c604302c'),
                             (0x50e7f11, 'c604305d'), (0x50e7f3c, 'c604315d'),
                             (0x50e7f8a, '41c604040a')):
    fixed(data, address, instruction)
print(f"wire key {read_va(data, key, 2)!r} at {key:#x}; dotted-address call and 7 frame stores matched")
