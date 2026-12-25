"""Offline compressed-frame call order, using the parent reader interpreter."""
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import verify as V

X = V.X
X.HEAP_SIZE = 12 << 20
image = X.load_image()
rel = image.relative()
for slot in (0x64E7790, 0x64E7798, 0x64E0AE8, 0x64E0990):
    print(hex(slot), hex(rel[slot]))
for va in (V.LZ4, 0x47855C0):
    print('FDE', list(map(hex, image.exact_fde(va))))

size = 4000001
good = V.lz4_block(b'A' * 3984371)
assert len(good) == size


def replay(reader, body, patch=None):
    run = V.Run(image, reader, dict(time_header=False, desc='compressed', limit=size+9), patch)
    m = run.m
    m.step_limit = 500000
    mem = m.memory
    mem.statics[0x64f01a8] = mem.statics[0x64f0198] = 0
    events = []

    def progress(cpu):
        assert cpu.regs[X.RDI] == 0x43460d
        nested = mem.read(cpu.regs[X.RSI] + 32, 8)
        assert mem.read(nested, 8) == 0x44e70c
        args = mem.read(nested + 8, 8)
        events.append(('progress', *(mem.read(mem.read(args+i, 8), 8) for i in (16, 32))))

    def observe(cpu):
        run.observe(cpu)
        offset, decoded, encoded = run.observer[-1]
        assert offset == 32
        events.append(('decoded', decoded, encoded))

    step = m.step

    def trace(row):
        if row.va == V.LZ4:
            events.append(('decode', m.regs[X.RDX], m.regs[X.RCX]))
        return step(row)

    m.step = trace
    m.slots[rel[0x64e0990]] = lambda cpu: mem.put_bytes(cpu.regs[X.RDI], bytes(12))
    m.slots[rel[0x64e0ae8]] = progress
    m.slots[rel[0x64e7798]] = observe
    first = run.poll([('d', bytes.fromhex(V.frame(size, 1))), ('d', body[:-1]), ('p', None)], False)
    assert first['result'] is None
    start = events.copy()
    events.clear()
    last = run.poll([('d', body[-1:])], False)
    result = last['result']
    if result[0] == 'ok':
        assert bytes.fromhex(result[1]) == b'A' * 3984371
        result = ('ok', len(result[1]) // 2)
    return first['reads'], start, last['reads'], events, result


for reader, call in [('rpc', 0x5ab5946), ('listener', 0x2b79c33)]:
    print(reader, list(map(hex, image.exact_fde(V.READERS[reader]['entry']))))
    for name, body in [('limit', (size+10).to_bytes(4, 'little') + good[4:]),
                       ('offset', good[:4] + bytes(3) + good[7:]),
                       ('success', size.to_bytes(4, 'little') + good[4:])]:
        result = replay(reader, body)
        print(reader, name, result, flush=True)
    assert image.blob[image.offset(call):image.offset(call)+3] in (bytes.fromhex('4c89f6'), bytes.fromhex('4c89fe'))
    changed = replay(reader, body, {call+2: 0xd6})  # mov rsi,r10
    assert changed[3] != result[3]
    print(reader, 'observer control', hex(call), changed)
