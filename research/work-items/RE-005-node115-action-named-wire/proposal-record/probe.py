"""Static proposal writer replay with explicit end and votes boundaries."""
from pathlib import Path
import hashlib
import sys

sys.path.insert(0, "tools")
import re015_signed_action_rmp_115 as r

BODY, END, VOTES, QUORUM, CATEGORY = 0x241d410, 0x226cf70, 0x2d57390, 0x2459ba0, 0x245a590
image = r.Image(Path("artifacts/node/115/hl-node").read_bytes())
print("RE-005 #115", r.SHA256, sys.argv[0])
for a, b in r.fde_rows(image, [BODY, END, VOTES, QUORUM, CATEGORY, r.sa_U64,
                               r.sa_WS, r.sa_ADDRH, r.sa_TOHEX]).values():
    print(hex(a), hex(b), hashlib.sha256(image.code(a, b-a)).hexdigest())
for a, n in [(0x459f78, 4), (0x5ed3d4, 5), (0x459ad0, 8)]:
    print(hex(a), image.read(a, n).hex())
assert image.word(r.sa_TOHEX_GOT) == r.sa_TOHEX


class Proposal(r.Machine):
    def transfer(self, target, call, va):
        if call and BODY < va < 0x241d7c8 and target != r.sa_RESERVE:
            self.trace.append((target, self.load(r.SER_AT+16, 8)))
            if len(self.trace) == self.error:
                if target == r.sa_WS:
                    self.regs[0], self.regs[2] = 1, 0x1234
                else:
                    for i, word in enumerate([2**63, 1, 0x1234]):
                        self.store(self.regs[7]+8*i, 8, word)
                return None
        return super().transfer(target, call, va)


def nested(m):
    if m.trace[-1][0] == END:
        assert m.regs[6] == r.SER_AT and m.regs[8] == r.sa_ST_AT+88
        assert (m.regs[2], m.regs[1]) == (0x459f78, 4)
        marker = 0xc0
    else:
        assert m.regs[2] == r.SER_AT and m.regs[6] == r.sa_ST_AT+48
        marker = 0x90
    n = m.load(r.SER_AT+16, 8)
    if m.load(r.SER_AT, 8) == n:
        m.store(r.SER_AT, 8, n+1)
    m.store(r.BUF_AT+n, 1, marker)
    m.store(r.SER_AT+16, 8, n+1)
    m.store(m.regs[7], 8, r.sa_OK_TRIPLE)


def run(m, mode, tag, size, quorum, room, error=0):
    m.reset()
    r.sa_install(m, image)
    m.trace, m.error = [], error
    m.stubs[END] = m.stubs[VOTES] = nested
    m.add_region(r.SER_AT, 32)
    buf = m.add_region(r.BUF_AT, 2048, b'abc')
    out = m.add_region(r.OUT_AT, 24, b'Z'*24)
    m.store(r.SER_AT, 8, room+3)
    m.store(r.SER_AT+8, 8, r.BUF_AT)
    m.store(r.SER_AT+16, 8, 3)
    m.store(r.SER_AT+27, 1, mode)
    st = m.add_region(r.sa_ST_AT, 128)
    m.add_region(r.STR_AT, size+3, b'T'*size+b'xyz')
    for off, ptr, n in [(0, 0, size), (24, size, 3)]:
        for i, x in enumerate([n, r.STR_AT+ptr, n]):
            r.put(st, off+8*i, 8, x)
    r.put(st, 80, 8, quorum)
    st[100:120] = bytes(range(20))
    r.put(st, 120, 4, 0x12340000 | tag)
    original = bytes(st)
    m.regs[7], m.regs[6], m.regs[2] = r.OUT_AT, r.sa_ST_AT, r.SER_AT
    m.run(BODY)
    n = m.load(r.SER_AT+16, 8)
    assert buf[:3] == b'abc' and not any(buf[n:]) and st == original
    return bytes(buf[3:n]), bytes(out), m.trace


m = Proposal(image)
for mode in (0, 1):
    for tag in range(4):
        for size, q in zip([0, 31, 32, 255, 256], [127, 128, 256, 65536, 2**64-1]):
            case = mode, tag, size, q
            wire, result, trace = run(m, *case, 0)
            assert result == r.sa_OK_TRIPLE.to_bytes(8, 'little') + b'Z'*16
            assert run(m, *case, 2000) == (wire, result, trace)
            key = [r.sa_WS] if mode else []
            assert [t for t, n in trace] == [r.sa_WS, r.sa_WS, END, *key,
                                           VOTES, *key, r.sa_ADDRH, QUORUM, CATEGORY]
            print("wire", *case, wire.hex())
            for i, (target, n) in enumerate(trace, 1):
                partial, status, calls = run(m, *case, 0, i)
                assert calls == trace[:i] and partial == wire[:n-3]
                assert status == b''.join(x.to_bytes(8, 'little') for x in [2**63, 1, 0x1234])
                if target in (END, VOTES) or (tag == size == 0):
                    print("fault", *case, hex(target), partial.hex(), status.hex())
for site in (0x241d60a, 0x241d61f, 0x241d62f):
    changed = Proposal(image, {site: image.code(site, 1)[0] ^ 1})
    assert run(changed, 1, 2, 32, 256, 0) != run(m, 1, 2, 32, 256, 0)
    print("detected", hex(site))

# Stop before the content copy so no large allocation or fake bytes are needed.
for size in (65535, 65536, 0x12345678, 0xffffffff):
    m.reset()
    r.sa_install(m, image)
    m.add_region(r.SER_AT, 32)
    buf = m.add_region(r.BUF_AT, 8)
    m.store(r.SER_AT, 8, 8)
    m.store(r.SER_AT+8, 8, r.BUF_AT)
    m.regs[7], m.regs[6], m.regs[2] = r.SER_AT, r.STR_AT, size
    m.stops[0x25e8ce3] = "header"
    try:
        m.run(r.sa_WS)
    except r.Boundary as stop:
        assert stop.args[0] == "header"
    else:
        raise AssertionError("missed header stop")
    print("header", size, buf[:m.load(r.SER_AT+16, 8)].hex())
