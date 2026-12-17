"""Static instruction evaluation only. Run at repository root."""
import hashlib
import struct
import sys
from pathlib import Path

sys.path.insert(0, 'tools')
import re015_signed_action_rmp_115 as r

START = 0x245a590
TABLE = 0x5ed144
image = r.Image(Path('artifacts/node/115/hl-node').read_bytes())
bounds = r.fde_rows(image, [START, 0x2407d40, 0x241d410, r.sa_RESERVE])
assert bounds[START][1] == 0x245a938
print('RE-005 #115', r.SHA256, 'python3', sys.argv[0])
for lo, hi in bounds.values():
    print(hex(lo), hex(hi), hashlib.sha256(image.code(lo, hi-lo)).hexdigest())
for site in (0x2407f92, 0x241d626):
    raw = image.code(site, 5)
    assert raw[0] == 232 and site+5+struct.unpack('<i', raw[1:])[0] == START
    print('call', hex(site), raw.hex())
table = image.read(TABLE, 16)
print(hex(TABLE), table.hex(), [hex(TABLE+d) for d in struct.unpack('<4i', table)])


def field(machine, tag, mode, room):
    m = machine
    m.reset()
    r.sa_install(m, image)
    m.add_region(r.SER_AT, 32)
    m.add_region(r.OUT_AT, 24, b'Z'*24)
    buf = m.add_region(r.BUF_AT, 48, b'xyz')
    m.store(r.SER_AT, 8, room+3)
    m.store(r.SER_AT+8, 8, r.BUF_AT)
    m.store(r.SER_AT+16, 8, 3)
    m.store(r.SER_AT+27, 1, mode)
    m.regs[7], m.regs[6], m.regs[2] = r.OUT_AT, r.SER_AT, 0x123400 | tag
    m.run(START)
    n = m.load(r.SER_AT+16, 8)
    assert m.load(r.OUT_AT, 8) == r.sa_OK_TRIPLE
    assert m.load(r.OUT_AT+8, 16) == int.from_bytes(b'Z'*16, 'little')
    assert buf[:3] == b'xyz' and not any(buf[n:])
    return bytes(buf[3:n]), m.reserves


m = r.Machine(image)
for tag in range(4):
    for mode in (0, 1, 2, 255):
        wire, requests = field(m, tag, mode, 0)
        print(tag, mode, wire.hex(), requests)
        for room in range(26):
            assert field(m, tag, mode, room) == (
                wire, [(n, k) for n, k in requests if n+k > room+3])
for site, tag in [(0x245a5cc, 0), (0x245a617, 0), (0x245a701, 1),
                  (0x245a689, 2), (0x245a6ca, 3)]:
    changed = r.Machine(image, {site: image.code(site, 1)[0] ^ 1})
    assert field(changed, tag, 1, 0) != field(m, tag, 1, 0)
    print('detected bit flip', hex(site))
site = 0x245a6ff
masked = r.Machine(image, {site: image.code(site, 1)[0] ^ 1})
assert field(masked, 1, 1, 0) == field(m, 1, 1, 0)
print('negative result: overwritten byte', hex(site), 'unchanged output')
