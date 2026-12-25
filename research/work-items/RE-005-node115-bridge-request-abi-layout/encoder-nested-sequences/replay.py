"""Trace real encoder calls from producers and synthetic nested descriptors."""
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'encoder-leaf-words'))
from replay import compare, image, record, rel, store, v, x

entry = rel[0x64e0140]
record([0x44e96a0, 0x44e6c40, entry, 0x169e1d0, 0x169e5a0,
        0x169e650, 0x169e6d0], 0x47b770, 5)


class Stop(Exception):
    pass


def observe(nodes, producer=None, patch=None):
    h = v.Harness(image, rel, patch)
    m, mem = h.m, h.mem
    step = m.step
    read = mem.read
    trace = []
    wire = bytearray()

    def load(p, node):
        tag, payload = node
        if tag < 7:
            store(h, p, tag, payload)
            return
        n = len(payload)
        q = h._alloc(40*n)
        mem.put_bytes(p, struct.pack('<5Q', tag, n, q, n, 0))
        for i, child in enumerate(payload):
            load(q+40*i, child)

    def describe(p):
        tag = read(p, 1)
        n = read(p+24, 8) if tag in (1, 2, 6, 7, 8, 9) else {0:20, 3:32, 4:32, 5:1}[tag]
        wire.extend(struct.pack('<BH', tag, n))
        if tag >= 7:
            for i in range(n):
                describe(read(p+16, 8)+40*i)
        elif n:
            q = read(p+16, 8) if tag in (1, 2, 6) else p+(8 if tag in (3, 4) else 1)
            wire.extend(mem.bytes_at(q, n))

    def watch(ins):
        if ins.va == entry:
            for i in range(m.regs[x.RDX]):
                describe(m.regs[x.RSI]+40*i)
        if ins.va in (entry, 0x169e445, 0x169e30d, 0x169e329, 0x169e2b3, 0x169e60e):
            trace.append(f'{ins.va:x}')
        if ins.va == 0x169e5a0:
            trace.append(f'h{read(m.regs[x.RDI],4)}@{m.regs[x.RDX]&0xffffffff}')
        if ins.va == 0x169e44a:
            raise Stop
        return step(ins)

    if producer:
        label = b'requestWithdrawal' if producer == 0x44e96a0 else b'invalidateWithdrawals'
        mem.put_bytes(v.VEC_ADDR-256, label)
        payload = bytes(range(56)) if producer == 0x44e96a0 else struct.pack(
            '<4Q', nodes, v.VEC_ADDR, nodes, 0x12345678aabbccdd)
        mem.put_bytes(v.REQ_ADDR, struct.pack('<3Q', len(label), v.VEC_ADDR-256, len(label))+payload)
        mem.put_bytes(v.VEC_ADDR, bytes(i % 256 for i in range(32*nodes)))
    else:
        for i, node in enumerate(nodes):
            load(v.REQ_ADDR+40*i, node)
    m.step = watch
    try:
        m.run(producer or entry, {x.RDI: v.OUT_ADDR, x.RSI: v.REQ_ADDR,
                                  x.RDX: 1 if producer else len(nodes)})
    except Stop:
        p = m.regs[x.RSP]+24
        cap, ptr, n = (read(p+i, 8) for i in (0, 8, 16))
        assert n <= cap and (not cap or h.allocs[ptr] == cap*32)
        out = mem.bytes_at(ptr, 32*n) if n else b''
        return wire.hex(), f'{cap} {out.hex()}', ' '.join(trace)
    raise AssertionError('missing encoder return')


def leaf(t, n):
    return t, bytes((t*17+i) % 256 for i in range(n))


a, b, c = leaf(0, 20), leaf(2, 33), leaf(6, 3)
fixed = (7, [a, (9, [leaf(1, 65), leaf(5, 1)])])
mixed = (9, [fixed, b, c])
array = (8, [mixed, mixed])
cases = [[], [fixed], [a, b, c], [array, mixed, b], [leaf(3, 32), leaf(4, 32)]]
for t in (7, 8, 9):
    cases.extend([[(t, [])], [b, (t, []), c], [(t, [fixed, fixed]), c]])
    for n in (0, 1, 31, 32, 33, 63, 64, 65, 257):
        cases.append([fixed, (t, [leaf(2, n), leaf(2, 32)]), c])
        cases.append([(8, [(t, [leaf(1, n), b])]), (9, [a, (8, []), c])])
rows = {}
for nodes, producer in ([(case, None) for case in cases] +
                        [(0, 0x44e96a0), (0, 0x44e6c40), (1, 0x44e6c40), (9, 0x44e6c40)]):
    key, out, trace = observe(nodes, producer)
    assert key not in rows
    rows[key] = out
    print(hex(producer or entry), key, '=>', out, trace)
for va, byte in [(0x169e5e6, 27), (0x169e2fd, 27), (0x169e238, 192), (0x169e20b, 192)]:
    key, out, trace = observe([array, mixed, b], patch={va: byte})
    assert rows[key] != out
    print('mutation', hex(va), byte, out, trace)
compare(rows)
