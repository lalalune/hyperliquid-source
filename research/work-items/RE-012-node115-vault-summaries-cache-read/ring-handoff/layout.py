# SPDX-License-Identifier: MIT
import sys
from pathlib import Path
from struct import pack, unpack
from hashlib import sha256

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'compute-handoff'))
from compute import X, bounds, check, target, fragment, STATE, TABLE, COMPUTE

BASE = X.HEAP_BASE + 0x40000
seen = set()


def probe(img, case, timed, patch=None):
    cap, head, n, first, left, right = case
    m = X.Machine(img, patch)
    rsp = X.STACK_TOP - 512
    m.regs[X.RSP] = rsp
    m.regs[X.R14] = STATE
    mem = m.memory
    mem.write(STATE+0xb00, 8, TABLE)
    mem.put_bytes(TABLE+0x1588, pack('<4Q', cap, BASE, head, n))
    mem.write(rsp+48, 1, 1)
    if not patch:
        step = m.step
        def log(ins):
            nxt = step(ins)
            if (ins.va, nxt) not in seen:
                print(hex(ins.va), m.read_code(ins.va,ins.size).hex(), ins.op, hex(nxt))
                seen.add((ins.va, nxt))
            return nxt
        m.step = log
    m.real |= {0x2382fa0}
    fragment(m, 0x2a5824b if timed else 0x2a58136, 0x2382fa0)
    check(mem.read(m.regs[X.RSP],8), 0x2a58626 if timed else 0x2a58381)
    check(m.regs[X.RDI], rsp+(192 if timed else 16))
    check(m.regs[X.RSI], rsp+48)
    args = unpack('<10Q', mem.bytes_at(rsp+48,80))
    end = BASE+208*(first+left)
    check(args, (2, BASE+208*first, end, BASE, BASE+208*right, 0, end, BASE, right, TABLE))
    return pack('<10Q', *args)


if __name__ == '__main__':
    img = target()
    bounds(img, [(COMPUTE,0x2a588ce),(0x2382fa0,0x2383651)])
    rows = [tuple(map(int,line.split())) for line in Path(sys.argv[1]).read_text().splitlines()]
    for timed in (False, True):
        data = b''.join(probe(img, row, timed) for row in rows)
        print('timed', timed, len(rows), 'wrapped', sum(r[-1]>0 for r in rows), sha256(data).hexdigest())
    for va in (0x2a5831b,0x2a58325,0x2a5832f,0x2a585b7,0x2a585c1,0x2a585cb):
        check(X.Machine(img).read_code(va,1), b'\xd0')
        try:
            probe(img, (7,5,6,5,2,4), va>=0x2a585ad, {va:207})
        except ValueError as exc:
            print('rejected',hex(va),exc)
        else:
            raise AssertionError('stride corruption passed')
