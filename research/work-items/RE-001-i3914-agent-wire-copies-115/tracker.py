"""RE-001 #3914. Compare full five-map AgentTracker snapshots on four #115 paths."""
from collections import Counter
from pathlib import Path
import runpy
import struct


MANIFEST_EXTERNAL = frozenset({'../../../src/l1-shared/tests/agent_wire_copies_115.rs', '../../../src/l1-shared/src/agent_wire/tracker.rs'})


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
x, require, BASE = H['x'], H['require'], H['TRACKER_VA']
JSON = (0x3be9d50, 0x4d6f9c0)
PACK = (0x2897160, 0x4d6fce0)
FAMILY = {JSON[0]: (0x3be9170, 0x3be99b0), JSON[1]: (0x4d6eef0, 0x4d6f1c0),
          PACK[0]: (0x28964b0, 0x2896be0), PACK[1]: (0x4d6eb40, 0x4d6f4d0)}
DATES = [None, H['make_ts'](2024, 2, 29, 12, 34, 56, 123000),
         H['make_ts'](2016, 12, 31, 23, 59, 59, 1123456789)]
NONCES = (32, 33, 2, 127, 128, 255, 256, 65535, 65536, 2**32-1, 2**32, 2**63, 2**64-1, 9, 0, 17)


def address(i):
    return bytes(range(i, i+20))


def pack(*args):
    return struct.pack('<'+'Q'*len(args), *args)


def setup(image, n, poison):
    h = H['TrackerHarness'](image, poison_byte=poison)
    h.hashers = {k: (7, 19) for k in H['LAYOUT']}
    h.m.memory.statics.update((key, value) for key, value in image.relative().items()
                              if key not in h.m.memory.statics)
    # Actual calls stay in the static interpreter. Use the tracker's allocator
    # and external service hooks. Record every visited FDE on the write path.
    h.m.real = image.fde_ends.keys()
    h.m.step_limit = 1_000_000
    records = []

    def add(idx, kind, entries):
        keys = [address(k) for k, _ in entries]
        h.build_map(BASE+72*idx, kind, [body for _, body in entries], keys, spare=2)

    def record(kind, *args):
        records.append('\t'.join(map(str, [n, kind, *args])))

    owners = [90, 2][:n]
    primary = []
    for i, owner in enumerate(owners):
        record('primary', owner, 15+i, 1-i)
        primary.append((owner, h.encode_opt_ts(DATES[1-i])+address(15+i)+bytes(32)))
    add(0, 'primary', primary)
    named = []
    for i, owner in enumerate(owners):
        count = n if i == 0 else 0
        ptr = h.alloc(count*56) if count else 8
        record('named', owner)
        for j in range(count):
            name = (b'a', b'', 'β"\n'.encode(), b'x'*32)[j % 4]
            where = h.alloc(len(name)) if name else 1
            if name:
                h.put(where, name)
            record('extra', owner, 40+j, (2+j) % 3, name.hex() or '-')
            h.put(ptr+56*j, pack(len(name), where, len(name)) +
                  h.encode_opt_ts(DATES[(2+j) % 3])+address(40+j))
        named.append((owner, pack(count, ptr, count)+bytes(32)))
    add(1, 'named', named)
    reverse = []
    for j in reversed(range(n)):
        record('reverse', 40+j, 90)
        reverse.append((40+j, bytes(28)+address(90)))
    add(2, 'a2u', reverse)
    queues = []
    for i, owner in enumerate(owners):
        values = NONCES[:n] if not i else ()
        cap = len(values)+2
        ptr, head = h.alloc(cap*8), cap-1
        for j, value in enumerate(values):
            h.wr(ptr+8*((head+j) % cap), value)
        record('nonces', owner, *values)
        queues.append((owner, pack(cap, ptr, head, len(values))+bytes(32)))
    add(3, 'nonces', queues)
    pending = []
    for i, owner in enumerate(owners):
        record('pending', owner)
        items = []
        for j in reversed(range(n if not i else 0)):
            tag = 1+j % 2
            key = 150+j//2
            record('removal', owner, key, tag)
            items.append((address(key).hex(), DATES[tag]))
        pending.append((address(owner).hex(), items))
    h.build_pending_map(pending, spare=2)
    return h, records


def emit(h, entry, mode):
    out, ser, vec = x.HEAP_BASE, x.HEAP_BASE+0x100, x.HEAP_BASE+0x200
    before = h.get(BASE, h.arena-BASE)
    buf = h.alloc(32768)
    h.put(vec, pack(32768, buf, 0))
    if entry in JSON:
        h.put(ser, pack(vec, ser+48, 2, 0, 0))
        h.put(ser+48, b'  ')
        args = {x.RDI: BASE, x.RSI: ser}
    else:
        h.put(ser, pack(vec, 0))
        h.wr(ser+11, int(mode == 'map'), 1)
        args = {x.RDI: out, x.RSI: BASE, x.RDX: ser}
    h.m.seen.clear()
    h.m.steps = 0
    value = h.call(entry, args)
    require(h.get(BASE, len(before)) == before, "writer changed tracker storage")
    if entry in JSON:
        require(value == 0 and h.rd(ser+24) == 0, 'JSON result')
    else:
        require(value == out and h.rd(out) == 0x8000000000000004, 'MessagePack result')
    require(h.rd(vec+8) == buf and h.rd(vec+16) <= 32768, 'output bounds')
    return h.get(buf, h.rd(vec+16))


def controls(image):
    h, _ = setup(image, 0, 0x5a)
    out, ser, vec = x.HEAP_BASE, x.HEAP_BASE+0x100, x.HEAP_BASE+0x200
    buf = h.alloc(8)
    rows = ['length\theader']
    for n in [0, 15, 16, 65535, 65536, 2**32-1]:
        headers = []
        for entry in (0x25e7940, 0x57ceba0):
            h.put(vec, pack(8, buf, 0))
            h.put(ser, pack(vec, 0))
            h.put(out, bytes(24))
            value = h.call(entry, {x.RDI: out, x.RSI: ser, x.RDX: n})
            require(value == out and h.rd(out) == 2 and 0 < h.rd(vec+16) <= 5, 'length result')
            headers.append(h.get(buf, h.rd(vec+16)))
        require(headers[0] == headers[1], 'length helpers')
        rows.append(f'{n}\t{headers[0].hex()}')
    for entry in PACK:
        for mode, offset, header in [('map', 0x2f, 0x85), ('array', 0x61, 0x95)]:
            pristine = emit(h, entry, mode)
            require(h.m.read_code(entry+offset-1, 5) == bytes.fromhex("ba05000000"), "count instruction")
            h.m.cache.clear()
            h.m.patches[entry+offset] = 4
            wrong = emit(h, entry, mode)
            del h.m.patches[entry+offset]
            h.m.cache.clear()
            require(pristine[0] == header and wrong == bytes([header-1])+pristine[1:], 'count control')
    print('12 array lengths, 4 field count mutations detected')
    return rows


def run(image):
    paths = ['case\tmode\tentry\tbytes\tsteps\tinstructions']
    visits = Counter()
    inputs, outputs = [], []
    for n in (0, 1, 2, 15, 16):
        first, records = setup(image, n, 0xa5)
        second, other = setup(image, n, 0x5a)
        require(records == other, 'fixtures')
        inputs.extend(records)
        for mode, entries in [('json', JSON), ('array', PACK), ('map', PACK)]:
            results = []
            for h, entry in zip((first, second), entries, strict=True):
                data = emit(h, entry, mode)
                results.append(data)
                seen = h.m.seen
                require(entry in seen and all((a in seen) == bool(n) for a in FAMILY[entry]), 'agent calls')
                visits.update({image.fde(pc) for pc in seen})
                paths.append(f'{n}\t{mode}\t{entry:#x}\t{len(data)}\t{h.m.steps}\t{len(seen)}')
            require(results[0] == results[1], f'{n} {mode} outputs')
            outputs.append(f'{n}\t{mode}\t{results[0].hex()}')
    fdes = ['start\tend\ttraces']+[f'{a:#x}\t{end:#x}\t{count}' for (a, end), count in sorted(visits.items())]
    print('node #115', H['SHA256'])
    print(len(paths)-1, 'tracker writes', len(visits), 'FDEs visited,', len(outputs), 'equal pairs')
    return {name+'.tsv': '\n'.join(table)+'\n' for name, table in
            [('tracker-lengths', controls(image)), ('tracker-input', inputs), ('tracker-output', outputs), ('tracker-fdes', fdes), ('tracker-paths', paths)]}


if __name__ == '__main__':
    check_manifest()
    for name, table in run(x.load_image(x.BINARY, H['SHA256'])).items():
        require((HERE/name).read_text() == table, name)
