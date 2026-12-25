# SPDX-License-Identifier: MIT
"""Follow the timestamp stores inside the vault reader's wake path."""
import sys
import subprocess
from pathlib import Path
from struct import pack_into
from hashlib import sha256

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'wake-first-match'))
from match import Waiters, BASE, KEY, LOCK, X, check, prepare, trial

MAX = 2**63-1
CASES = [(-1, 999999999, 7), (9, 999999999, 2), (10, 49, 3), (10, 50, 4),
         (10, 51, 0xffffffff), (11, 0, 0), (11, 1, 0x80000000),
         (11, 999729630, 1), (11, 999729631, 1), (11, 999729632, 1),
         (MAX, 999729630, 1), (MAX, 999729631, 1)]


class OverflowEdge(Exception):
    pass


class Clock(Waiters):
    hooks = Waiters.hooks | {0x5bb23f6}

    def __init__(self, keys, inputs, expected):
        super().__init__(keys)
        self.sec, self.ns, self.seed = inputs
        self.expected = expected

    def step(self, m, pc):
        if pc == 0x5bb2240:
            nxt = super().step(m, pc)
            m.memory.write(self.bucket+40, 4, self.seed)
            return nxt
        if pc in (0x5bb228b, 0x5bb22e5):
            nxt = super().step(m, pc)
            m.regs[X.RAX] = self.sec % 2**64
            m.regs[X.RDX] = self.ns
            return nxt
        if pc in (0x5bb239c, 0x5bb23f6):
            read = m.memory.read
            self.actual = [read(self.bucket+k, n) for k, n in ((40, 4), (24, 8), (32, 4))]
            if pc == 0x5bb23f6:
                check(self.events, ['time'])
                check(self.actual, [int(self.expected[0]), 10, 50])
                check((read(LOCK, 8), read(self.bucket, 8)), (2, 1))
                check(self.expected[1:], ['overflow'])
                raise OverflowEdge
            check(list(map(str, self.actual)), self.expected)
        return super().step(m, pc)

    def verify(self, before, after, nodes, bucket):
        # The parent checks all other bucket and list bytes against its equal-clock case.
        restored = bytearray(after)
        pack_into('<QI', restored, bucket+24-BASE, 10, 50)
        offset = bucket+40-BASE
        restored[offset:offset+4] = before[offset:offset+4]
        super().verify(before, restored, nodes, bucket)


def main():
    img = prepare()
    rows = Path(sys.argv[1]).read_text().splitlines()
    check(len(rows), 15)
    data = ''.join('%d %d %d\n' % c for c in CASES)
    outputs = subprocess.check_output([sys.argv[2]], input=data, text=True).splitlines()
    check(len(outputs), len(CASES))

    def run(keys, i, changes=None, trace=False):
        case = Clock(keys, CASES[i], outputs[i].split())
        try:
            value = trial(img, i, 2, keys, changes, trace, case)
        except OverflowEdge:
            result = 'overflow'
        else:
            check(value, rows[i])
            result = sha256(value.encode()).hexdigest()
        print(case.first, CASES[i], outputs[i], case.actual, result)

    for keys in ([KEY], [LOCK, KEY, LOCK, KEY]):
        for i in range(len(CASES)):
            run(keys, i, trace=(len(keys), i) in ((1, 11), (4, 8)))
    for va, old, new, i in [(0x5bb22f0, 0x7e, 0x76, 0), (0x5bb229a, 0x77, 0x73, 3),
                            (0x5bb22fa, 13, 12, 4), (0x5bb2319, 50, 49, 6),
                            (0x5bb232a, 0x72, 0x76, 8), (0x5bb2330, 0x80, 0x81, 11)]:
        check(X.Machine(img).read_code(va, 1), bytes([old]))
        try:
            run([KEY], i, {va: new})
        except ValueError as exc:
            print('rejected', hex(va), old, new, str(exc)[:100])
        else:
            raise AssertionError('mutation passed')


if __name__ == '__main__':
    main()
