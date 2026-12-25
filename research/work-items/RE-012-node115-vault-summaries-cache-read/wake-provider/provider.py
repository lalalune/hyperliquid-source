# SPDX-License-Identifier: MIT
"""Read the provider result through the actual clock wrapper in the vault wake trace."""
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'wake-clock'))
from clock import Clock, X, CASES, KEY, LOCK, OverflowEdge, check, prepare, trial
from wake import join

ENTRY = 0x5c842e0
ERRNO = X.HEAP_BASE + 0x380000
MASK = 2**64 - 1


class Unwrap(Exception):
    pass


class Provider(Clock):
    hooks = Clock.hooks | set(range(ENTRY, 0x5c84379))

    def __init__(self, keys, inputs, expected, errno=None):
        super().__init__(keys, inputs, expected)
        self.errno = errno
        self.calls = []

    def step(self, m, pc):
        r = m.regs
        if pc in (0x5bb228b, 0x5bb22e5):
            row = X.decode(m.read_code, pc)
            check((row.op, row.target), ('call', ENTRY))
            self.events.append('time')
            self.stack = r[X.RSP]
            self.resume = row.next
            m.real |= {ENTRY}
            return m.step(row)
        if pc not in range(ENTRY, 0x5c84379):
            return super().step(m, pc)
        row = X.decode(m.read_code, pc)
        if pc == 0x5c842ed:
            check((row.op, m.address(row.a)), ('calli', 0x64e1248))
            buf = r[X.RSI]
            check((r[X.RDI], buf), (1, self.stack-48))
            self.calls.append('clock_gettime')

            def read_time(cpu):
                if self.errno is None:
                    cpu.memory.write(buf, 8, self.sec & MASK)
                    cpu.memory.write(buf+8, 8, self.ns & MASK)
                    cpu.regs[X.RAX] = 0
                else:
                    cpu.regs[X.RAX] = MASK

            m.stub(read_time)
            return row.next
        if pc == 0x5c84341:
            check((row.op, m.address(row.a)), ('calli', 0x64dffc8))
            check(self.errno is not None, True)
            self.calls.append('errno')

            def location(cpu):
                cpu.memory.write(ERRNO, 4, self.errno)
                cpu.regs[X.RAX] = ERRNO

            m.stub(location)
            return row.next
        if pc in (0x5c84339, 0x5c84373):
            check((row.op, m.address(row.a)), ('calli', 0x64df6a0))
            error = self.errno is not None
            check(self.calls, ['clock_gettime', 'errno'] if error else ['clock_gettime'])
            check(self.events, ['time'])
            check(self.expected, ['error'])
            check(pc, 0x5c84373 if error else 0x5c84339)
            args = tuple(r[k] for k in (X.RDI, X.RSI, X.RDX, X.RCX, X.R8))
            check(args, (0x949294, 43, self.stack-32, 0x64c3270, 0x64c3368 if error else 0x64c3380))
            payload = m.memory.read(args[2], 8)
            check(payload, self.errno << 32 | 2 if error else 0x64c3350)
            check((m.memory.read(LOCK, 8), m.memory.read(self.bucket, 8)), (2, 1))
            print('unwrap', hex(pc), m.read_code(pc, row.size).hex(), hex(payload), hex(args[4]))
            raise Unwrap
        nxt = m.step(row)
        if pc == 0x5c8430f:
            m.real -= {ENTRY}
            check(self.calls, ['clock_gettime'])
            check((nxt, r[X.RSP]), (self.resume, self.stack))
            check((r[X.RAX], r[X.RDX]), (self.sec & MASK, self.ns))
        return nxt


def main():
    img = prepare()
    join.bounds(img, [(ENTRY, 0x5c843a9)])
    rel = subprocess.check_output(['readelf', '-rW', 'artifacts/node/115/hl-node'], text=True)
    for slot, symbol in [(0x64e1248, 'clock_gettime@GLIBC_2.17'), (0x64dffc8, '__errno_location@GLIBC_2.2.5')]:
        line, = [s for s in rel.splitlines() if s.startswith(f'{slot:016x} ')]
        check(line.split()[2:], ['R_X86_64_GLOB_DAT', '0000000000000000', symbol, '+', '0'])
        print(line)
    for slot, addr in [(0x64df6a0, 0x1680c30), (0x64c3350, 0x9493a7)]:
        check(img.relative()[slot], addr)
        print('relative', hex(slot), hex(addr))
    for slot, line, column in [(0x64c3368, 101, 68), (0x64c3380, 103, 58)]:
        loc = img.location(slot, img.relative())
        check(loc[1:], (line, column))
        print(hex(slot), loc[0].split('/')[-1], line, column)
    for va, literal in [(0x949294, b'called `Result::unwrap()` on an `Err` value'), (0x9493a7, b'invalid timestamp')]:
        off = img.offset(va)
        check(bytes(img.blob[off:off+len(literal)]), literal)
        print(hex(va), literal)
    rows = Path(sys.argv[1]).read_text().splitlines()
    data = ''.join('%d %d %d\n' % c for c in CASES)
    outputs = subprocess.check_output([sys.argv[2]], input=data, text=True).splitlines()
    vectors = [(v, out.split(), None) for v, out in zip(CASES, outputs, strict=True)]
    vectors.extend([((11, n, 1), ['error'], e) for n, e in
                    [(1000000000, None), (-1, None), (1 << 32, None), (0, 22), (0, 0xffffffff)]])

    def run(keys, i, changes=None, trace=False):
        case = Provider(keys, *vectors[i])
        try:
            actual = trial(img, i % 15, 2, keys, changes, trace, case)
        except Unwrap:
            result = 'error'
        except OverflowEdge:
            result = 'overflow'
        else:
            check(actual, rows[i % 15])
            result = 'return'
        expected = case.expected[-1]
        check(result, expected if expected in ('overflow', 'error') else 'return')
        print(case.first, i, vectors[i], result)

    for keys in ([KEY], [LOCK, KEY, LOCK]):
        for i in range(len(vectors)):
            run(keys, i, trace=(len(keys), i) in ((1, 8), (3, 12), (1, 15)))
    for va, old, new, i in [(0x5c842ef, 85, 86, 8), (0x5c84303, 0x73, 0x77, 12),
                            (0x5c842fb, 0xe8, 0xe0, 8), (0x5c84350, 2, 3, 15),
                            (0x5c84327, 0x83, 0x82, 12)]:
        check(X.Machine(img).read_code(va, 1), bytes([old]))
        try:
            run([KEY], i, {va: new})
        except ValueError as exc:
            print('rejected', hex(va), str(exc)[:100])
        else:
            raise AssertionError('mutation passed')


if __name__ == '__main__':
    main()
