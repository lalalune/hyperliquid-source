"""Offline #115 quorum field, including its unsigned integer writer."""
import hashlib
import sys
from pathlib import Path

sys.path.insert(0, "tools")
import re015_signed_action_rmp_115 as r

FIELD = 0x2459ba0
image = r.Image(Path("artifacts/node/115/hl-node").read_bytes())
print("RE-005 #115", r.SHA256, sys.argv[0])
for a, b in r.fde_rows(image, [FIELD, r.sa_U64, 0x241d410]).values():
    print(hex(a), hex(b), hashlib.sha256(image.code(a, b-a)).hexdigest())
print("caller", image.code(0x241d607, 21).hex())


def field(m, mode, value, room, error=None):
    m.reset()
    r.sa_install(m, image)
    m.add_region(r.SER_AT, 32)
    out = m.add_region(r.OUT_AT, 24, b'Z'*24)
    buf = m.add_region(r.BUF_AT, 32, b'abc')
    for off, x in enumerate([3+room, r.BUF_AT, 3]):
        m.store(r.SER_AT+8*off, 8, x)
    m.store(r.SER_AT+27, 1, mode)
    m.regs[7], m.regs[6], m.regs[2] = r.OUT_AT, r.SER_AT, value
    if error is not None:
        def fault(cpu):
            assert cpu.regs[2] == value and cpu.regs[6] == r.SER_AT
            cpu.store(cpu.regs[7], 8, error)
            cpu.store(cpu.regs[7]+8, 8, 0x123456789abcdef0)
        m.stubs[r.sa_U64] = fault
    m.run(FIELD)
    n = m.load(r.SER_AT+16, 8)
    assert buf[:3] == b'abc' and not any(buf[n:])
    return bytes(buf[3:n]), bytes(out), m.reserves


m = r.Machine(image)
for mode in [0, 1, 2, 255]:
    for value in [0, 127, 128, 255, 256, 65535, 65536, 2**32-1, 2**32,
                  0x123456789abcdef0, 2**64-1]:
        wire, result, requests = field(m, mode, value, 0)
        assert result == r.sa_OK_TRIPLE.to_bytes(8, "little") + b'Z'*16
        print("wire", mode, value, wire.hex(), requests)
        for room in range(17):
            assert field(m, mode, value, room) == (
                wire, result, [(n, k) for n, k in requests if n+k > room+3])
    for error in (0, 1, 3):
        wire, result, _ = field(m, mode, 256, 0, error)
        assert wire == (b'\xa6quorum' if mode else b'')
        assert result == b''.join(x.to_bytes(8, 'little') for x in
                                  [2**63, error, 0x123456789abcdef0])
        print("error", mode, error, wire.hex() or "-", result.hex())
for site in [0x2459be4, 0x2459c0a, 0x25e9f70]:
    changed = r.Machine(image, {site: image.code(site, 1)[0] ^ 1})
    assert field(changed, 1, 256, 16) != field(m, 1, 256, 16)
    print("detected", hex(site))
