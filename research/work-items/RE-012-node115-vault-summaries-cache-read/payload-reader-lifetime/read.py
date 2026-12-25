# SPDX-License-Identifier: MIT
"""Follow the untracked payload from entry through release on a shared cache."""
from hashlib import sha256
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'equal-count-selection'))
import join
from join import LOCK, X, check, fragment, ready, target


class SlowPath(Exception):
    pass


def trial(img, i, initial, changes=None, trace=False):
    path = ready.PATHS[0]
    events = []

    def run(m, start, stop):
        mem = m.memory
        if start == ready.PAYLOAD:
            check(stop, 0x2a4a5a6)
            check(mem.read(LOCK, 8), 16)
            # Other simulated readers may have left or arrived after get_len.
            mem.write(LOCK, 8, initial)
            header = mem.bytes_at(LOCK, 32)
            step = m.step

            def observed(ins):
                nxt = step(ins)
                if trace and ready.PAYLOAD <= ins.va < 0x2a4ac50:
                    print(hex(ins.va), m.read_code(ins.va, ins.size).hex(), ins.op, hex(nxt))
                if ins.va == 0x2a4a5e0 and nxt == 0x2a4a5e2:
                    check(mem.bytes_at(LOCK, 32), header)
                    raise SlowPath(nxt)
                return nxt

            m.step = observed
            fragment(m, start, path[0])
            check(mem.read(LOCK, 8), initial+16)
            events.append(header)
            return
        if start == 0x2a4a8a4:
            check(m.read_code(path[2], 5), bytes.fromhex('f0480fc107'))
            check(m.regs[X.RDI], LOCK)
            check(m.regs[X.RAX], 2**64-16)
            old = mem.read(LOCK, 8)
            check(old, initial+16)
            staged = mem.bytes_at(m.regs[X.RSP]+0x70, 24)
            mem.write(LOCK, 8, (old+m.regs[X.RAX]) % (1 << 64))
            m.regs[X.RAX] = old
            if trace:
                print('0x2a4a6e7 f0480fc107 local-xadd 0x2a4a6ec')
            fragment(m, 0x2a4a6ec, start)
            check(mem.bytes_at(LOCK, 32), events[0])
            check(mem.bytes_at(m.regs[X.RSP]+0x70, 24), staged)
            events.append(staged)
        fragment(m, start, stop)

    with patch.object(join, 'fragment', run):
        result = join.query(img, path, i, 17, changes)
    check(len(events), 2)
    return result


if __name__ == '__main__':
    img = target()
    rows = Path(sys.argv[1]).read_text().splitlines()
    check(len(rows), 15)
    for initial in (0, 16, 48, 2**64-32):
        for i, expected in enumerate(rows):
            result = trial(img, i, initial, trace=initial == 0 and i == 0)
            check(result, expected)
            print('case', initial, initial+16, initial, i, sha256(result.encode()).hexdigest())
    for initial in (8, 24, 2**64-16):
        try:
            trial(img, 0, initial)
        except SlowPath as exc:
            print('slow', initial, hex(exc.args[0]))
        else:
            raise AssertionError('unexpected acquisition')
    for va, old, new in [(0x2a4a5f7, 16, 32), (0x2a4a6dc, 240, 224),
                         (0x2a4a6e3, 168, 176), (0x2a4a7f6, 16, 8)]:
        check(X.Machine(img).read_code(va, 1), bytes([old]))
        try:
            trial(img, 0, 16, {va: new})
        except ValueError as exc:
            print('rejected', hex(va), old, new, exc)
        else:
            raise AssertionError('mutation passed')
