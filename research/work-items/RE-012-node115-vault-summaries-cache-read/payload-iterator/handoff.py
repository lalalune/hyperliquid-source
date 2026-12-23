# SPDX-License-Identifier: MIT
"""Compare both cache payload paths with the reconstructed Rust selector."""
import struct
import sys
from hashlib import sha256
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'collector-boundaries'))
from compare import Reader, X, check, e

CACHE = e.H + 0x6000
CLOSURE = e.H + 0x7000
PATHS = ((0x2a4a67a, 0x2a4a6af, 0x2a4a6e7), (0x2a4a997, 0x2a4a9cf, 0x2a4ab05))


def fragment(m, pc, end):
    for _ in range(200000):
        if pc == end:
            return
        row = m.cache.get(pc)
        if row is None:
            row = X.decode(m.read_code, pc)
            m.cache[pc] = row
        pc = m.step(row)
    raise X.Halt('fragment limit')


class Handoff(Reader):
    def __init__(self, image, path, patches=None):
        super().__init__(image, patches)
        self.path = path
        self.m.real |= {e.COLLECT}
        # Reader.select supplies records and validates the result. Replace its
        # direct collector invocation with the payload's own call instruction.
        self.m.run = self.payload

    def observe(self, mode, n):
        self.length = n
        return super().observe(mode, n)

    def payload(self, entry, args):
        check(entry, e.COLLECT)
        m = self.m
        mem = m.memory
        mem.put_bytes(e.ITER, bytes([0xcc])*32)
        header = struct.pack('<4Q', 16, 40, e.RECORDS, self.length)
        mem.put_bytes(CACHE+0x6a8, header)
        mem.write(CACHE+0x118, 8, 0)
        mem.put_bytes(CLOSURE, struct.pack('<4Q', CACHE, e.REQUEST, e.CUTOFF, CLOSURE+32))
        self.collect(CLOSURE, args[X.RDI])
        check(mem.bytes_at(CACHE+0x6a8, 32), header)

    def collect(self, closure, out):
        m = self.m
        mem = m.memory
        cache, leader, cutoff = struct.unpack('<3Q', mem.bytes_at(closure, 24))
        rsp = X.STACK_TOP-0x800
        m.regs = [X.POISON]*16
        m.regs[X.RSP], m.regs[X.RSI], m.regs[X.RDI] = rsp+0x128, closure, out
        fragment(m, 0x2a4a560, 0x2a4a5a6)
        check(m.regs[X.RSP], rsp)
        start, call, stop = self.path
        fragment(m, start, call)
        it = m.regs[X.RSI]
        expected = (e.RECORDS, e.RECORDS+self.length*120, leader, cutoff)
        check(struct.unpack('<4Q', mem.bytes_at(it, 32)), expected)
        check(X.decode(m.read_code, call).target, e.COLLECT)
        fragment(m, call, stop)
        check(m.regs[X.RSP], rsp)
        check(m.regs[X.RDI], cache+0x6a8)
        check(m.regs[X.RAX], 2**64-16)
        # Resume at the return copy after unlock and instrumentation.
        fragment(m, 0x2a4a8a4, 0x2a4a8d1)
        check(m.regs[X.RSP], rsp+0x128)


def target():
    blob = Path('artifacts/node/115/hl-node').read_bytes()
    digest = sha256(blob).hexdigest()
    check(digest, 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301')
    print(digest)
    img = X.Image(blob)
    for a, b in [(0x2a4a560, 0x2a4ac50), (e.COLLECT, 0x235db58), (e.NEXT, 0x294f19e)]:
        check(img.exact_fde(a), (a, b))
        off = img.offset(a)
        print(hex(a), hex(b), sha256(blob[off:off+b-a]).hexdigest())
    return img


def compare(reader, rows):
    check(len(rows), 108)
    for i, line in enumerate(rows):
        check(reader.observe(('all', 'inclusive', 'leader')[i//36], i%36), line)
    print(hex(reader.path[1]), len(rows), sha256('\n'.join(rows).encode()).hexdigest())


if __name__ == '__main__':
    img = target()
    rows = Path(sys.argv[1]).read_text().splitlines()
    for path in PATHS:
        compare(Handoff(img, path), rows)
        for va, old, new in [(path[0]+10, 0xc0, 0xb0), (path[0]+14, 120, 119)]:
            r = Handoff(img, path, {va:new})
            check(X.Machine(img).read_code(va, 1), bytes([old]))
            try:
                r.observe('all', 5)
            except ValueError as exc:
                actual, expected = exc.args[0]
                check(actual[1]-expected[1], 4200 if old == 192 else -5)
                print('rejected', hex(va), old, new, 'end delta', actual[1]-expected[1])
            else:
                raise AssertionError('mutation passed')
