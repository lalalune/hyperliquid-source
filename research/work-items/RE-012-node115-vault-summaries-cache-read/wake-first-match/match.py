# SPDX-License-Identifier: MIT
"""Compare bucket edits and the external wake boundary during a vault read."""
from hashlib import sha256
from pathlib import Path
from struct import pack_into
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'wake-bucket-miss'))
from wake import BASE, KEY, LOCK, NODE, X, check, prepare, trial


class Waiters:
    hooks = {0x5bb2240, 0x5bb228b, 0x5bb22e5, 0x5bb239c}

    def __init__(self, keys):
        self.first = keys.index(KEY)
        self.events = []

    def step(self, m, pc):
        row = X.decode(m.read_code, pc)
        if pc == 0x5bb2240:
            # Supply a valid bucket timestamp before its first use.
            self.bucket = m.regs[X.R14]
            m.memory.write(self.bucket+24, 8, 10)
            m.memory.write(self.bucket+32, 4, 50)
            return m.step(row)
        if pc == 0x5bb239c:
            check(row.op, 'jmpi')
            check(m.address(row.a), 0x64e06b8)
            args = tuple(m.regs[r] for r in (X.RDI, X.RSI, X.RDX, X.RCX, X.RAX))
            check(args, (202, NODE+64*self.first+32, 129, 1, 0))
            check(m.memory.read(self.bucket, 8), 0)
            check(m.memory.read(LOCK, 8), 0)
            check(m.memory.read(args[1], 4), 0)
            check(m.memory.read(args[1]-16, 8), 0)
            self.events.append('wake')
            def returned(cpu):
                cpu.regs[X.RAX] = 0

            m.stub(returned)
            return m.pop()
        check((row.op, row.target, m.regs[X.RDI]), ('call', 0x5c842e0, 1))
        self.events.append('time')

        def clock(cpu):
            cpu.regs[X.RAX], cpu.regs[X.RDX] = 10, 50
            cpu.keep_rdx = True

        m.stub(clock)
        return row.next

    def verify(self, before, after, nodes, bucket):
        check(self.events, ['time', 'wake'])
        expected = bytearray(before)
        rest = nodes.copy()
        chosen = rest.pop(self.first)
        pack_into('<QI', expected, bucket+24-BASE, 10, 50)
        pack_into('<QQ', expected, bucket+8-BASE, rest[0] if rest else 0, rest[-1] if rest else 0)
        for node, successor in zip(rest, rest[1:]+[0]):
            pack_into('<Q', expected, node+8-BASE, successor)
        pack_into('<Q', expected, chosen+16-BASE, 0)
        pack_into('<I', expected, chosen+32-BASE, 0)
        for offset, (actual, wanted) in enumerate(zip(after, expected)):
            if actual != wanted:
                raise ValueError(('bucket/list byte', offset, actual, wanted))


def main():
    img = prepare()
    rel = subprocess.check_output(['readelf', '-rW', 'artifacts/node/115/hl-node'], text=True)
    line, = [s for s in rel.splitlines() if s.startswith('00000000064e06b8 ')]
    check(line.split()[2:], ['R_X86_64_GLOB_DAT', '0000000000000000', 'syscall@GLIBC_2.2.5', '+', '0'])
    print(line)
    rows = Path(sys.argv[1]).read_text().splitlines()
    check(len(rows), 15)
    for pattern in ('K', 'Kx', 'xK', 'xKx', 'xKxK', 'KK'):
        keys = [KEY if c == 'K' else LOCK for c in pattern]
        for i, row in enumerate(rows):
            case = Waiters(keys)
            value = trial(img, i, 2, keys, match=case, trace=i == 0 and pattern in ('xK', 'xKxK'))
            check(value, row)
            print('case', pattern, case.first, hex(NODE+64*case.first+32), i, sha256(value.encode()).hexdigest())
    for va, old, new, keys in [(0x5bb22df, 16, 8, [LOCK, KEY]),
                               (0x5bb22d5, 0x0a, 0x02, [LOCK, KEY, LOCK]),
                               (0x5bb2353, 32, 36, [KEY]),
                               (0x5bb2383, 129, 128, [KEY, KEY]),
                               (0x5bb2388, 1, 2, [KEY])]:
        check(X.Machine(img).read_code(va, 1), bytes([old]))
        try:
            trial(img, 0, 2, keys, {va: new}, match=Waiters(keys))
        except ValueError as exc:
            print('rejected', hex(va), old, new, str(exc)[:100])
        else:
            raise AssertionError('mutation passed')


if __name__ == '__main__':
    main()
