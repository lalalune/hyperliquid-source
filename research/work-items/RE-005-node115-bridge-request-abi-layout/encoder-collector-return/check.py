"""Replay synthetic and producer-derived descriptors at the encoder entry."""
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'encoder-leaf-words'))
from replay import compare, image, record, rel, store, v, x

base = Path(__file__).resolve().parent.parent
entry = rel[0x64e0140]


class Trace(v.Harness):
    def _free(self, m):
        self.frees.append((m.regs[x.RDI], m.regs[x.RSI]))


def run(key, patch=None):
    h = Trace(image, rel, patch)
    h.frees = []
    m, mem = h.m, h.mem
    step = m.step
    data = iter(bytes.fromhex(key))
    from itertools import islice

    def load(p, tag):
        n = int.from_bytes(bytes(islice(data, 2)), 'little')
        if tag < 7:
            store(h, p, tag, bytes(islice(data, n)))
            return
        q = h._alloc(40*n)
        mem.put_bytes(p, struct.pack('<5Q', tag, n, q, n, 0))
        for i in range(n):
            load(q+40*i, next(data))

    count = 0
    for tag in data:
        load(v.REQ_ADDR+40*count, tag)
        count += 1

    def fields(p, *offsets):
        return tuple(mem.read(p+i, 8) for i in offsets)

    events = []
    def watch(ins):
        if ins.va == 0x169e44a:
            cap, ptr, n = fields(m.regs[x.RSP], 24, 32, 40)
            events.append((cap, ptr, n))
        if ins.va == 0x169bf30:
            cap, ptr, n = events[0]
            assert fields(m.regs[x.RSI], 0, 56, 112, 120, 128, 136) == (
                0, 0, ptr, ptr, cap, ptr+32*n)
            events.append(len(h.frees))
        if ins.va == 0x169e4a2:
            cap, ptr, n = events[0]
            assert h.frees[events[1]:] == ([(ptr, cap*32)] if cap else [])
            events.append(fields(v.OUT_ADDR, 0, 8, 16))
        return step(ins)

    m.step = watch
    m.run(entry, {x.RDI:v.OUT_ADDR, x.RSI:v.REQ_ADDR, x.RDX:count})
    first, _, result = events
    cap, ptr, n = result
    assert fields(v.OUT_ADDR, 0, 8, 16) == result
    assert cap == n == first[2]*32
    assert not n or (h.allocs[ptr] == n and ptr != first[1])
    assert ptr not in [p for p, size in h.frees]
    return f'{cap} {n} '+(mem.bytes_at(ptr, n).hex() if n else ''), first, result, h.frees


if __name__ == '__main__':
    record([entry, 0x169bf30], 0x47b770, 5)
    rows = {}
    for line in (base/'encoder-nested-sequences/offline.log').read_text(encoding="utf-8").splitlines():
        if not line.startswith('0x'):
            continue
        key = line.split(' ')[1]
        value, first, result, frees = run(key)
        rows[key] = value
        print(key, first, result, frees, '=>', value.rstrip())
    assert len(rows) == 72
    key = list(rows)[2]
    for va in (0x169c088, 0x169c092):
        changed = run(key, {va:0})[0]
        assert changed != rows[key]
        print('mutation', hex(va), 0, changed)
    compare(rows)
