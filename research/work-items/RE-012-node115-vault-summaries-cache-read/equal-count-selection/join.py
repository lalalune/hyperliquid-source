# SPDX-License-Identifier: MIT
import sys
from hashlib import sha256
from pathlib import Path
from struct import pack
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'live-count-poll'))
import live
import ready
from count import CACHE, LOCK, LENGTH, WRAP, X, bounds, check, fragment, target
from ready import e

RING = X.HEAP_BASE + 0x200000


def cached(m, cached_count, live_count, refresh, readers):
    mem = m.memory
    m.real |= {WRAP}
    mem.write(CACHE+0x128, 4, 10**9)
    mem.write(CACHE+0x6c8, 1, 0)
    header = pack('<4Q', readers, 13, e.RECORDS, cached_count)
    check(mem.bytes_at(LOCK, 32), header)
    fragment(m, 0x2969470, LENGTH)
    fragment(m, LENGTH, 0x2a42640)
    check(m.read_code(0x2a42640, 9), bytes.fromhex('f0480fc183a8060000'))
    check(m.regs[X.RBX]+0x6a8, LOCK)
    check(m.regs[X.RAX], 2**64-16)
    check(mem.read(LOCK, 8), readers+16)
    mem.write(LOCK, 8, readers)
    m.regs[X.RAX] = readers+16
    fragment(m, 0x2a42649, 0x29694b4)
    check(mem.bytes_at(LOCK, 32), header)
    check((m.regs[X.RAX], m.regs[X.R12]), (cached_count, live_count))
    pc = 0x29694b4
    for _ in range(2):
        pc = m.step(X.decode(m.read_code, pc))
    check(pc, 0x2969615 if not refresh else 0x29694bd)
    return pc


def query(img, path, i, marker, changes=None, trace=False):
    reader = ready.Ready(img, path, changes)
    m = reader.m
    mem = m.memory
    seen = []
    incoming = []
    locate = mem.locate

    def guard(addr, size):
        if addr < RING+97*208 and addr+size > RING:
            raise ValueError(('live row access', addr, size))
        return locate(addr, size)

    def joined(cpu, start, end):
        if start != 0x29694b4:
            fragment(cpu, start, end)
            if end == 0x2969382:
                incoming.extend(m.regs)
            return
        check(end, 0x2969618)
        # Replace Ready's supplied results before either count poll.
        m.regs[:] = incoming
        mem.write(LOCK+8, 8, 13)
        mem.put_bytes(live.TABLE+0x1588, pack('<4Q', 97, RING, 91, 6))
        mem.put_bytes(RING+91*208, bytes([marker])*6*208)
        mem.locate = guard
        saved = m.slots.copy()
        with patch.object(live, 'start', lambda *_: m), patch.object(live, 'compare', cached):
            pc = live.poll(img, (6, 6, 0), 0)
        m.slots = saved
        seen.append(pc)
        fragment(m, pc, end)

    if trace:
        step = m.step
        visited = set()
        def log(ins):
            nxt = step(ins)
            if (ins.va, nxt) not in visited:
                print(hex(ins.va), m.read_code(ins.va, ins.size).hex(), ins.op, hex(nxt))
                visited.add((ins.va, nxt))
            return nxt
        m.step = log
    with patch.object(ready, 'fragment', joined):
        result = reader.produce(7199999+i//3, i%3-1)
    check(seen, [0x2969615])
    check(mem.bytes_at(LOCK+8, 24), pack('<3Q', 13, e.RECORDS, 6))
    return result


if __name__ == '__main__':
    img = target()
    bounds(img, [(0x2969340, 0x29698c1), (0x2a366a0, 0x2a36bb2),
                 (LENGTH, 0x2a42a5c), (WRAP, 0x29b90b2), (ready.WRAPPER, 0x29bbfe8)])
    rows = Path(sys.argv[1]).read_text().splitlines()
    check(len(rows), 15)
    for path in ready.PATHS:
        for i, row in enumerate(rows):
            for marker in (17, 238):
                actual = query(img, path, i, marker, trace=(path == ready.PATHS[1] and i == 7 and marker == 17))
                check(actual, row)
                print('case', hex(path[1]), i, marker, *row.split()[:3], sha256(actual.encode()).hexdigest())
    for va, old, new in [(0x2a36780, 0xa0, 0x98), (0x2a42635, 0xc0, 0xb0),
                         (0x29694b8, 0x84, 0x85), (0x29696ea, 0x26, 0x10),
                         (0x2969756, 1, 0)]:
        check(X.Machine(img).read_code(va, 1), bytes([old]))
        try:
            query(img, ready.PATHS[1], 7, 17, {va: new})
        except ValueError as exc:
            print('rejected', hex(va), old, new, exc)
        else:
            raise AssertionError('mutation passed')
