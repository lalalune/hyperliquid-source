"""Static #115 vote pair, normal serializer settings."""
from pathlib import Path
import hashlib
import sys

sys.path.insert(0, "tools")
import re015_signed_action_rmp_115 as r

PAIR, ADDRESS, RECORD, FINISH = 0x228dc90, 0x22962a0, 0x241cb90, 0x22999e0
image = r.Image(Path("artifacts/node/115/hl-node").read_bytes())
assert image.word(r.sa_TOHEX_GOT) == r.sa_TOHEX


def evidence(entries):
    print("RE-005 #115", r.SHA256, sys.argv[0])
    print("hex GOT", hex(r.sa_TOHEX_GOT), hex(image.word(r.sa_TOHEX_GOT)))
    for a, b in r.fde_rows(image, entries).values():
        print(hex(a), hex(b), hashlib.sha256(image.code(a, b-a)).hexdigest())


def setup(m, mode, room, fault):
    m.reset()
    r.sa_install(m, image)
    m.add_region(r.SER_AT, 32)
    buf = m.add_region(r.BUF_AT, r.BUF_SIZE, b'abc')
    out = m.add_region(r.OUT_AT, 24, b'Z'*24)
    m.store(r.SER_AT, 8, room+3)
    m.store(r.SER_AT+8, 8, r.BUF_AT)
    m.store(r.SER_AT+16, 8, 3)
    m.store(r.SER_AT+27, 1, mode)
    m.regs[7] = r.OUT_AT
    m.trace = []
    m.fault = fault
    return buf, out


class Pair(r.Machine):
    def transfer(self, target, call, va):
        if call and target in (r.sa_WS, r.sa_U64):
            self.trace.append((target, self.load(r.SER_AT+16, 8)))
            if len(self.trace) == self.fault:
                if target == r.sa_WS:
                    self.regs[0], self.regs[2] = 1, 0x1234
                else:
                    self.store(self.regs[7], 8, 1)
                    self.store(self.regs[7]+8, 8, 0x1234)
                return None
        return super().transfer(target, call, va)


def result(m, buf, out):
    n = m.load(r.SER_AT+16, 8)
    assert buf[:3] == b'abc' and not any(buf[n:])
    expected = [2**63, 1, 0x1234] if m.fault else [r.sa_OK_TRIPLE]
    assert out[:8*len(expected)] == b''.join(x.to_bytes(8, 'little') for x in expected)
    return bytes(buf[3:n]), bytes(out), m.trace


def run(m, mode, tag, weight, room, fault=0):
    buf, out = setup(m, mode, room, fault)
    st = m.add_region(r.sa_ST_AT, 40, bytes(range(40)))
    r.put(st, 24, 8, weight)
    st[32] = tag
    m.regs[6], m.regs[2], m.regs[1] = r.sa_ST_AT, r.sa_ST_AT+24, r.SER_AT
    m.run(PAIR)
    return result(m, buf, out)


if __name__ == "__main__":
    evidence([PAIR, ADDRESS, RECORD, FINISH, r.sa_TOHEX, r.sa_WS, r.sa_U64])
    m = Pair(image)
    for mode in (0, 1):
        for tag in (0, 1, 2, 255):
            for weight in (0, 127, 128, 255, 256, 65535, 65536, 2**32-1, 2**32, 2**64-1):
                case = mode, tag, weight
                wire, status, trace = run(m, *case, 0)
                assert run(m, *case, 128) == (wire, status, trace)
                assert [a for a, n in trace] == [r.sa_WS, r.sa_U64]
                print("wire", *case, wire.hex())
                for i, (_, n) in enumerate(trace, 1):
                    partial, error, calls = run(m, *case, 0, i)
                    assert calls == trace[:i] and partial == wire[:n-3]
                    if weight == 128:
                        print("fault", *case, i, partial.hex(), error.hex())
    for site in (0x228dccf, 0x241cbfd, 0x241cd11):
        changed = Pair(image, {site: image.code(site, 1)[0] ^ 1})
        assert run(changed, 1, 0, 128, 0) != run(m, 1, 0, 128, 0)
        print("detected", hex(site))
