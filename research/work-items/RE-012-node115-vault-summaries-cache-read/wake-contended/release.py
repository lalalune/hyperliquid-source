# SPDX-License-Identifier: MIT
"""Replay both vault bucket release edges with a second, distinct queue."""
from hashlib import sha256
from pathlib import Path
from struct import pack_into
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'wake-first-match'))
from match import Waiters, NODE, KEY, LOCK, X, check, prepare, trial
from wake import join

HEAD = NODE + 0x1000
SLOW = 0x5bb66b0


class Release(Waiters):
    hooks = Waiters.hooks | {0x5bb2358, 0x5bb23a7}

    def __init__(self, hit, count, cached, trace=False):
        super().__init__([KEY])
        self.hit, self.count, self.cached, self.trace = hit, count, cached, trace
        self.cas = []
        self.wakes = []

    def step(self, m, pc):
        if pc == 0x5bb2240 and not self.hit:
            return m.step(X.decode(m.read_code, pc))
        if pc == 0x5bb239c:
            row = X.decode(m.read_code, pc)
            check((row.op, m.address(row.a)), ("jmpi", 0x64e06b8))
            check(tuple(m.regs[r] for r in (X.RDI, X.RSI, X.RDX, X.RCX, X.RAX)),
                  (202, NODE+32, 129, 1, 0))
            check(m.memory.read(self.bucket, 8), self.remaining)
            self.events.append("wake")
            m.stub(lambda cpu: cpu.regs.__setitem__(X.RAX, 0))
            return m.pop()
        if pc in Waiters.hooks:
            return super().step(m, pc)
        check(pc, 0x5bb2358 if self.hit else 0x5bb23a7)
        mem = m.memory
        bucket = m.regs[X.R14]
        check(mem.read(bucket, 8), 1)
        check(mem.read(LOCK, 8), 0)
        # Other threads publish a queue while the bucket is held.
        tail = HEAD + 64*(self.count-1)
        for node in range(HEAD, tail+1, 64):
            mem.write(node, 8, tail if self.cached or node == tail else 0)
            mem.write(node+8, 8, node-64 if self.cached and node != HEAD else 0)
            mem.write(node+16, 8, node+64 if node != tail else 0)
            mem.write(node+24, 4, 1)
        expected = bytearray(mem.bytes_at(HEAD, 64*self.count))
        for i in range(1, self.count):
            pack_into('<Q', expected, i*64+8, HEAD+64*(i-1))
        if self.count > 1:
            pack_into('<Q', expected, 0, tail-64)
        pack_into('<I', expected, tail-HEAD+24, 0)
        mem.write(bucket, 8, HEAD | 1)
        m.real |= {SLOW}
        for _ in range(140):
            if pc in (0x5bb237a, 0x2a4ab1e):
                break
            if pc in (0x5bb235f, 0x5bb23ae):
                size = 5
                check(m.read_code(pc, size), bytes.fromhex('f0490fc106'))
                check((m.regs[X.R14], m.regs[X.RAX]), (bucket, 2**64-1))
                old = mem.read(bucket, 8)
                mem.write(bucket, 8, old-1)
                m.regs[X.RAX] = old
                nxt = pc+size
            else:
                row = X.decode(m.read_code, pc)
                size = row.size
                if pc in (0x5bb23ee, 0x5bb23e5):
                    check((m.address(row.a), m.regs[X.RDI]), (0x64ec150, bucket))
                if pc == 0x5bb6785:
                    check((row.op, m.address(row.a)), ('jmpi', 0x64e06b8))
                    args = tuple(m.regs[r] for r in (X.RDI, X.RSI, X.RDX, X.RCX, X.RAX))
                    check(args, (202, tail+24, 129, 1, 0))
                    check(mem.read(tail+24, 4), 0)
                    self.wakes.append(args[1])
                    m.stub(lambda cpu: cpu.regs.__setitem__(X.RAX, 0))
                    nxt = m.pop()
                    check(nxt, 0x5bb23f4 if self.hit else 0x2a4ab1e)
                else:
                    nxt = m.step(row)
                    if row.op == 'cmpxchg':
                        self.cas.append((hex(pc), int(m.zf)))
            if self.trace:
                print(hex(pc), m.read_code(pc, size).hex(), hex(nxt))
            pc = nxt
        check(pc, 0x5bb237a if self.hit else 0x2a4ab1e)
        check(self.wakes, [tail+24])
        check(self.cas, [('0x5bb66df', 1)] + ([('0x5bb6735', 0), ('0x5bb6735', 1)] if self.count == 1 else []))
        self.remaining = HEAD if self.count > 1 else 0
        check(mem.read(bucket, 8), self.remaining)
        check(mem.bytes_at(HEAD, len(expected)), bytes(expected))
        return pc

    def verify(self, before, after, nodes, bucket):
        from wake import BASE
        expected = bytearray(before)
        pack_into('<Q', expected, bucket-BASE, self.remaining)
        if self.hit:
            super().verify(expected, after, nodes, bucket)
        else:
            check(self.events, [])
            check(bytes(expected) == after, True)


def setup():
    img = prepare()
    join.bounds(img, [(SLOW, 0x5bb678b)])
    rel = subprocess.check_output(['readelf', '-rW', 'artifacts/node/115/hl-node'], text=True)
    line, = [s for s in rel.splitlines() if s.startswith('00000000064e06b8 ')]
    check(line.split()[2:], ['R_X86_64_GLOB_DAT', '0000000000000000', 'syscall@GLIBC_2.2.5', '+', '0'])
    print(line)
    return img


if __name__ == '__main__':
    img = setup()
    rows = Path(sys.argv[1]).read_text().splitlines()
    check(len(rows), 15)
    for hit in (False, True):
        for count, cached in [(1, True), (2, False), (4, False), (4, True)]:
            for i, row in enumerate(rows):
                case = Release(hit, count, cached, i == 0 and count == (4 if hit else 1) and cached != hit)
                result = trial(img, i, 2, [KEY if hit else LOCK], match=case)
                check(result, row)
                print(hit, count, cached, i, case.cas, hex(case.remaining), hex(case.wakes[0]), case.events,
                      sha256(result.encode()).hexdigest())
    for va, old, new in [(0x5bb6707, 8, 32), (0x5bb6763, 17, 49), (0x5bb6768, 253, 255),
                         (0x5bb676b, 24, 28), (0x5bb6773, 24, 32), (0x5bb677a, 129, 128)]:
        check(X.Machine(img).read_code(va, 1), bytes([old]))
        try:
            trial(img, 0, 2, [KEY], {va: new}, match=Release(True, 4, False))
        except ValueError as exc:
            print('rejected', hex(va), old, new, str(exc)[:100])
        else:
            raise AssertionError('mutation passed')
