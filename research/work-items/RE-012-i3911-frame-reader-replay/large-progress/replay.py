"""Static reader replay with a larger private interpreter memory region."""
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import verify as V

X = V.X
X.HEAP_SIZE = 10 << 20
image = X.load_image()
rel = image.relative()
print("slots", [(hex(s), hex(rel[s])) for s in (0x64e0990, 0x64e0ae8, 0x64df6c8)])
for va in (0x43460d, 0x44e70c):
    print(hex(va), V.template(image, va))


def trace(reader, size, parts, patches=None):
    run = V.Run(image, reader, dict(time_header=False, desc="large", limit=size), patches)
    mem = run.m.memory
    mem.statics[0x64f01a8] = 0  # already initialized
    mem.statics[0x64f0198] = 0
    reports = []

    def capture(m):
        assert m.regs[X.RDI] == 0x43460d
        nested = mem.read(m.regs[X.RSI] + 32, 8)
        assert mem.read(nested, 8) == 0x44e70c
        args = mem.read(nested + 8, 8)
        assert mem.read(args, 8) == V.FUT + 0x30
        assert mem.read(V.FUT + 0x30, 8) == V.DESC
        assert all(mem.read(args + i, 8) == rel[0x64df6c8] for i in (24, 40))
        reports.append(tuple(mem.read(mem.read(args + i, 8), 8) for i in (16, 32)))

    run.m.slots[rel[0x64e0990]] = lambda m: mem.put_bytes(m.regs[X.RDI], bytes(12))
    run.m.slots[rel[0x64e0ae8]] = capture
    events = [('d', bytes.fromhex(V.frame(size, 0)))]
    rows = []
    for i, n in enumerate(parts):
        reports.clear()
        if n:
            events.append(('d', bytes(n)))
        if i + 1 < len(parts):
            events.append(('p', None))
        elif sum(parts) < size:
            events.append(('e', None))
        poll = run.poll(events, False)
        result = poll['result']
        status = result[0] if result else 'pending'
        if status == 'ok':
            assert len(result[1]) == 2 * size
        rows.append((n, status, poll['requested'], poll['reads'], reports.copy()))
        events = []
    return rows


cases = [(3999999, [3999999]), (4000000, [4000000]),
         (4000001, [4000000, 1]), (8000003, [3999999, 1, 0, 4000002, 1]),
         (8000003, [8000003]), (8000003, [4000000, 3999999])]
vectors = []
for reader, spec in V.READERS.items():
    print(reader, list(map(hex, image.exact_fde(spec['entry']))))
    for size, parts in cases:
        rows = trace(reader, size, parts)
        print(reader, size, rows)
        for poll, (n, status, requested, reads, reports) in enumerate(rows):
            values = ','.join(f'{a}/{b}' for a, b in reports) or '-'
            vectors.append(f'{reader}\t{size}\t{poll}\t{n}\t{status}\t{requested}\t{values}\n')
    cmp_va = 0x5ab555d if reader == 'rpc' else 0x2b79856
    at = image.offset(cmp_va)
    assert image.blob[at:at+7] == bytes.fromhex('4881ff00093d00')
    for byte, size in [(4000001, 4000000), (3999999, 3999999)]:
        patch = dict(enumerate(byte.to_bytes(4, 'little'), cmp_va + 3))
        changed = trace(reader, size, [size], patch)
        assert changed != trace(reader, size, [size])
        print(reader, 'threshold control', hex(cmp_va), byte, changed)

tsv = HERE / 'polls.tsv'
if sys.argv[1:] == ['--record']:
    tsv.write_text(''.join(vectors), encoding="utf-8")
assert tsv.read_text(encoding="utf-8") == ''.join(vectors)
print('verified polls', len(vectors))
