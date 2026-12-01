"""Bind the two copy calls, the marker guard and the destination format on the pinned ELF."""
import hashlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from freeze_snapshot_115 import fixed, read_va, relative_relocations, rip_target

data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(data).hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
rel = relative_relocations(data)
for site in (0x4468379, 0x44684dc):
    assert rel[rip_target(data, site, b"\xff\x15", 6)] == 0x15028f0
assert rip_target(data, 0x446839c, bytes.fromhex("488d05"), 7) == 0x44dbed0
assert rip_target(data, 0x44dbee3, bytes.fromhex("488d05"), 7) == 0x1696d50
for site, record in ((0x44683a8, b"\xc0\x0b/checkpoint\x00"), (0x44683e9, b"\xc0\x01/\xc0\x00"), (0x446845b, b"\xc0\x01/\xc0\x00")):
    addr = rip_target(data, site, bytes.fromhex("488d35"), 7)
    assert read_va(data, addr, len(record)) == record
assert rip_target(data, 0x4468482, b"\xe8", 5) == 0x1696b90
assert rel[rip_target(data, 0x4468494, b"\xff\x15", 6)] == 0x1500d20
assert rip_target(data, 0x44684b4, bytes.fromhex("0f85"), 6) == 0x4468643
for site, instruction in ((0x44682ef,"498b6f18"), (0x4468388,"48896c2448"), (0x446842a,"c644244802"),
                          (0x4468477,"be02000000"), (0x44684ba,"488b542468488b4c2470"),
                          (0x44684cb,"4c89ef488bb424d800000041b801000000")):
    fixed(data, site, instruction)
print("2 copy calls, 3 format records, typed-marker branch and historical operands matched")
