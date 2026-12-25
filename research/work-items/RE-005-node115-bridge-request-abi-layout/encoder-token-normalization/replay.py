"""Trace the request encoder through the return from token normalization."""
from pathlib import Path
import struct
import subprocess
import sys

sys.path.insert(0, 'research/work-items/RE-011-node115-bridge-request-abi-emulation')
import verify as v
import x86_115 as x

image = v.load_image()
rel = image.relative()
entry = rel[0x64e0140]
assert entry == 0x169e350
for start in (0x44e96a0, 0x44e6c40, entry, 0x169c190, 0x169dcc0, 0x169da90, 0x169db30):
    a, b = image.exact_fde(start)
    off = image.offset(a)
    print('FDE', hex(a), hex(b), image.blob[off:off+b-a].hex())
for a, n in [(0x47b72c, 10), (0x47b6b8, 8), (0x47b6d8, 8)]:
    off = image.offset(a)
    raw = image.blob[off:off+n*4]
    print('table', hex(a), raw.hex(), [hex(a+i) for i in struct.unpack(f'<{n}i', raw)])
errors = {0x6408d70: 'FixedPadding', 0x6408d88: 'DynamicPadding', 0x6408da0: 'LengthWord'}
print('overflow', hex(rel[0x64df520]), errors)


class Stop(Exception):
    pass


def observe(tree, patches=None, producer=None):
    h = v.Harness(image, rel, patches)
    m, mem = h.m, h.mem
    read = mem.read
    step = m.step
    cursor = v.VEC_ADDR
    args, output, calls = [], [], []

    def store(p, node):
        nonlocal cursor
        tag, length, children = node
        args.extend([tag, length, len(children)])
        q = cursor
        cursor += 40*len(children)
        size = len(children) if tag >= 7 else length
        mem.put_bytes(p, struct.pack('<5Q', tag, size, q, size, 0))
        for i, child in enumerate(children):
            store(q+40*i, child)

    def collect(p, token):
        kind = read(p, 4)
        if kind in (0, 2):
            assert read(p+8, 8) == token
            output.append(f' {kind}/{read(p+4, 4)}')
        else:
            assert kind in (1, 3, 4)
            n = read(p+24, 8)
            assert n == read(p+8, 8) == read(token+24, 8)
            output.append(f' {kind}/{n}')
            for i in range(n):
                collect(read(p+16, 8)+32*i, read(token+16, 8)+40*i)

    records, rows = [], []

    def describe(token):
        tag = read(token, 1)
        size = read(token+24, 8) if tag in (1, 2, 6) else 0
        n = read(token+24, 8) if tag >= 7 else 0
        args.extend([tag, size, n])
        for i in range(n):
            describe(read(token+16, 8)+40*i)

    def trace(ins):
        if ins.va == entry:
            records.extend(m.regs[x.RSI]+40*i for i in range(m.regs[x.RDX]))
        if ins.va in (0x169e371, 0x169c216, 0x169dd11, 0x169ddac, 0x169dd54, 0x169de00,
                      0x169dae3, 0x169db23, 0x169db83, 0x169dbc3):
            calls.append(f'{ins.va:x}')
        if ins.va in (0x169de3b, 0x169de48, 0x169de55):
            assert m.get(ins.a, 8) == rel[0x64df520]
            output.append(' '+errors[m.regs[x.RDI]])
            raise Stop
        if ins.va == 0x169e376:
            p = m.regs[x.RSP]+48
            assert read(p, 8) == read(p+16, 8) == len(records)
            for i, token in enumerate(records):
                if producer:
                    args.clear()
                    output.clear()
                    describe(token)
                collect(read(p+8, 8)+32*i, token)
                rows.append((' '.join(map(str, args))+'\n', ''.join(output)))
            raise Stop
        return step(ins)

    if producer:
        label = b'requestWithdrawal' if producer == 0x44e96a0 else b'invalidateWithdrawals'
        mem.put_bytes(v.VEC_ADDR-256, label)
        payload = bytes(56) if producer == 0x44e96a0 else struct.pack('<4Q', tree, v.VEC_ADDR, tree, 42)
        mem.put_bytes(v.REQ_ADDR, struct.pack('<3Q', len(label), v.VEC_ADDR-256, len(label))+payload)
        mem.put_bytes(v.VEC_ADDR, bytes(32*tree))
    else:
        store(v.REQ_ADDR, tree)
    m.step = trace
    try:
        m.run(producer or entry, {x.RDI: v.OUT_ADDR, x.RSI: v.REQ_ADDR, x.RDX: 1})
    except Stop:
        if producer:
            assert len(rows) == (5 if producer == 0x44e96a0 else 3)
            return rows, calls
        return ' '.join(map(str, args))+'\n', ''.join(output), ' '.join(calls)
    raise AssertionError('missing normalization')


def leaf(tag, size=0):
    return tag, size, []


def group(tag, *children):
    return tag, 0, children


limit = 2**64
wrap = 32*2**32
sizes = [0, 1, 31, 32, 33, 64, wrap-64, wrap-63, wrap-32, wrap-31,
         wrap, wrap+1, 2*wrap-32, limit-33, limit-32, limit-31, limit-1]
cases = [leaf(t, n) for t in range(7) for n in sizes]
for t in (7, 8, 9):
    cases.append(group(t))
    for c in range(10):
        child = leaf(c, 33) if c < 7 else group(c)
        cases.append(group(t, leaf(0), child, leaf(1, 0)))
    for u in (7, 8, 9):
        for k in (0, 6):
            cases.append(group(t, group(u, group(t, leaf(k))), leaf(4)))
    cases.append(group(t, leaf(2, wrap-32), leaf(1, limit-1)))
    cases.append(group(t, leaf(6), leaf(1, limit-1)))
inputs, expected = [], []
for case in cases:
    row, result, calls = observe(case)
    inputs.append(row)
    expected.append(result)
    print(row.strip(), '=>', result, 'calls', calls)
for producer, n in [(0x44e96a0, 0), (0x44e6c40, 0), (0x44e6c40, 7)]:
    rows, calls = observe(n, producer=producer)
    print('producer', hex(producer), n, 'calls', ' '.join(calls))
    for row, result in rows:
        inputs.append(row)
        expected.append(result)
        print(row.strip(), '=>', result)
for va, byte, case in [(0x169dd73, 30, leaf(2, 1)), (0x169ddce, 4, leaf(1, 32)),
                       (0x169dd7a, 254, leaf(6, wrap-32)), (0x169de0c, 3, group(9)),
                       (0x169ddb3, 3, group(8))]:
    row, result, _ = observe(case, {va: byte})
    assert result != expected[inputs.index(row)]
    print('mutation', hex(va), byte, row.strip(), result)
for exe in sys.argv[1:]:
    actual = subprocess.check_output([exe], input=''.join(inputs), text=True).splitlines()
    for i, (got, want) in enumerate(zip(actual, expected, strict=True)):
        assert got == want, (i, got, want)
    print(Path(exe).name, 'equal', len(actual), 'of', len(expected))
