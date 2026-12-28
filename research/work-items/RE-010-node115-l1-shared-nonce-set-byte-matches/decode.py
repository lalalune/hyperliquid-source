"""RE-010 #3914. Static node 115 replay at the five nonce deserializers."""
from collections import Counter
from pathlib import Path
import runpy
import struct


MANIFEST_EXTERNAL = frozenset({'../../../src/l1-shared/tests/nonce_decode_115.rs', '../../../src/l1-shared/src/nonce_set/msgpack.rs'})


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    from hashlib import sha256
    here = Path(__file__).resolve().parent
    entries = manifest_entries((here / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(here).as_posix() for p in here.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((here / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

HERE = Path(__file__).resolve().parent
H = runpy.run_path(str(HERE.parent/'RE-010-i3914-agent-tracker-emulation-115/verify.py'))
x, require = H['x'], H['require']
JSON = {0x2923da0: 0x1e29f50, 0x4227e90: 0x3fc6b20}
PACK = {0x2923c30: 0x17ca720, 0x4227d30: 0x2f44ba0, 0x5b07c50: 0x47c1ba0}
OUT, DE, DATA = (x.HEAP_BASE+i for i in (0, 128, 256))


def examples(kind):
    if kind == 'json':
        yield from (s.encode() for s in [
            '', '[]', '[0]', '[1, 1]', '[2,1]', '[1,1,', '[2,1,0,]', '[0,1,1,2]',
            '[1, 2, 3] trailing', ' \n[0, 1, 2, 18446744073709551615]\t', '[-0]', '[-1]',
            '[1, -1]', '[01]', '[0,]', '[,]', 'null', '{}', 'false', '[true]', '[null]', '["1"]',
            '[[1]]', '[1 2]', '[1\t,\n2\r,3]', '[0,9223372036854775808,18446744073709551615]',
            '[1,1,null]', '[1,2]{}', '[0, 10, 100, 1000]'])
        for n in (4, 5, 15, 16, 31, 32, 33, 129):
            yield str(list(range(n))).encode()
        return
    for raw in ('', '90', '90c0', '9100ff', '920100', '920000', '930101', '930101c0',
                '93010102', 'dc0000', 'dd00000000', 'dd00000003000102', 'dc0003000102',
                '91cf8000000000000000', '91cfffffffffffffffff', '92cf8000000000000000cfffffffffffffffff',
                '92cfffffffffffffffff00', 'c400', 'c50000', 'c600000000', 'c40101', 'c5000101',
                'c60000000101', 'c403010203', '91d30000000000000000', '91d3ffffffffffffffff',
                '9190', '91c400', '91c0', '91c2', '91c3', '91ff', '91e0', '91a0', '9180',
                '9201d10002', '92d07fcc80', '9201cc01', 'dc00', 'dd000000', 'c4', 'c500',
                'c6000000', 'c40201', 'c1', 'a0', '80', 'c0', 'c2', 'c3', '00', 'ff'):
        yield bytes.fromhex(raw)
    for n in (4, 5, 15, 16, 31, 32, 33, 128):
        yield (bytes([0x90+n]) if n < 16 else bytes([0xdc, 0, n]))+bytes(range(n))
    for signed in (False, True):
        for idx, size in enumerate((1, 2, 4, 8)):
            marker = (0xd0 if signed else 0xcc)+idx
            bit = 1 << (8*size-1)
            for v in (0, 1, bit-1, bit, bit*2-1):
                yield bytes([0x91, marker])+v.to_bytes(size, 'big')
            for n in range(size):
                yield bytes([0x91, marker])+bytes(n)
    for prefix in (b'', b'\x91'):
        for marker in range(256):
            yield prefix+bytes([marker])


def machine(image, poison, patches=None):
    h = H['TrackerHarness'](image, patches=patches, poison_byte=poison)
    m = h.m
    m.real = image.fde_ends.keys()
    mem = m.memory
    mem.statics = {**image.relative(), **mem.statics}
    mem.statics[0x6500098] = 1
    write = mem.write

    def cache(addr, size, value):
        if addr in (0x64fdc00, 0x64fdc08):
            mem.statics[addr] = value
        else:
            write(addr, size, value)
    mem.write = cache
    return h


def read(h, entry, data):
    m = h.m
    h.arena = H['ARENA_BASE']
    h.live.clear()
    h.put(OUT, bytes([h.poison])*256)
    m.memory.stack[:] = m.memory.fresh[0]
    h.put(DATA, data+bytes([h.poison])*16)
    if entry in JSON:
        h.put(DE, struct.pack('<9QBB6x', 0, 1, 0, DATA, len(data), 0, 0, 1, 0, 0, 128))
    else:
        h.put(DE, struct.pack('<4QBBH4x', DATA, len(data), DATA, len(data), 1, 0, 1024))
    m.steps = 0
    m.seen.clear()
    try:
        ret = h.call(entry, {x.RDI: OUT, x.RSI: DE})
    except x.Panicked:
        require((m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]) ==
                (0x7c958c, 31, 0x6483ff8), 'ordering panic')
        return 'order', None, []
    require(ret == OUT, 'return')
    if entry in JSON:
        if h.rd(OUT) == 1 << 63:
            return 'error', None, []
        at, cursor = OUT, h.rd(DE+40)
    else:
        tag = h.rd(OUT, 4)
        require(tag in (0, 1), 'result tag')
        if tag:
            return 'error', None, []
        at, cursor = OUT+8, len(data)-h.rd(DE+24)
        require(DATA+cursor == h.rd(DE+16), 'remaining slice')
    cap, ptr, head, count = (h.rd(at+offset) for offset in range(0, 32, 8))
    require(count <= cap and cursor <= len(data) and head == 0, 'ring')
    return 'ok', cursor, [h.rd(ptr+8*j) for j in range(count)]


def replay():
    image = x.load_image(x.BINARY, H['SHA256'])
    rel = image.relative()
    require((rel[0x64dfa60], rel[0x64fdc00], rel[0x64fdc08]) ==
            (0x6500098, 0x4756570, 0x47562d0), 'CPU and byte search slots')
    branches = {0x2923c30: 0x2923d30, 0x2923da0: 0x2923e80, 0x4227d30: 0x4227e20,
                0x4227e90: 0x4227f70, 0x5b07c50: 0x5b07d50}
    vectors = ['kind\thex\tstatus\tconsumed\tvalues']
    paths = ['entry\tprovider\tfill\tok\terror\torder\tsteps\tfde_starts']
    for kind, roots, expected in [('json', JSON, (16, 18, 3)), ('pack', PACK, (181, 426, 5))]:
        cases = list(dict.fromkeys(examples(kind)))
        baseline = {}
        for entry, provider in roots.items():
            for poison in (0x5a, 0xa5):
                h = machine(image, poison)
                counts, seen, steps = Counter(), set(), 0
                for data in cases:
                    result = read(h, entry, data)
                    require(provider in h.m.seen and h.get(DATA, len(data)) == data, 'input or path')
                    require(baseline.setdefault(data, result) == result, f'{entry:#x} {data.hex()}')
                    counts[result[0]] += 1
                    seen.update(h.m.seen)
                    steps += h.m.steps
                require((counts['ok'], counts['error'], counts['order']) == expected, 'outcomes')
                starts = ','.join(map(hex, sorted(seen.intersection(image.fde_ends))))
                paths.append('\t'.join(map(str, [hex(entry), hex(provider), hex(poison),
                                                 *expected, steps, starts])))
            # Relax the first unsigned comparison. A duplicate must now be accepted.
            pc = branches[entry]
            require(h.m.read_code(pc, 1) == b'\x72', 'strict branch')
            duplicate = b'[1, 1]' if kind == 'json' else b'\x92\x00\x00'
            v = 1 if kind == 'json' else 0
            mutant = machine(image, 0x5a, {pc: 0x76})
            require(baseline[duplicate][0] == 'order' and
                    read(mutant, entry, duplicate) == ('ok', len(duplicate), [v, v]), 'branch control')
            print(hex(entry), dict(counts), 'both fills and branch control passed', flush=True)
        for data, (status, cursor, values) in baseline.items():
            vectors.append('\t'.join([kind, data.hex() or '-', status, str(cursor or '-'),
                                      ','.join(map(str, values)) or '-']))
    return {'decode.tsv': '\n'.join(vectors)+'\n', 'decode-paths.tsv': '\n'.join(paths)+'\n'}


if __name__ == '__main__':
    check_manifest()
    for name, data in replay().items():
        require((HERE/name).read_text() == data, name)
