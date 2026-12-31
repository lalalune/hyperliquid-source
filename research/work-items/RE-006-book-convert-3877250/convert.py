"""Cross-link book user conversions through independent reader and writer paths."""
from hashlib import sha256
import json
import runpy
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

HERE = Path(__file__).resolve().parent
ITEMS = Path('research/work-items')
sys.path.insert(0, str(ITEMS/'RE-001-node115-foundation-json-time'))
from replay import census
sys.path.insert(0, str(ITEMS/'RE-006-book-user-state-194c500'))
from paths import SPOT, PERP

MD = Cs(CS_ARCH_X86, CS_MODE_64)


def digest(data):
    return sha256(data).hexdigest()


def rel(t, p):
    return p + 4 + struct.unpack('<i', t.read(p, 4))[0]


def op(t, a, i):
    assert a + i < t.fde[a]
    return next(MD.disasm(t.read(a+i, min(15, t.fde[a]-a-i)), a+i))


def edge(t, a, i, mnemonic='call'):
    ins = op(t, a, i)
    assert ins.mnemonic == mnemonic and ins.size == 5
    d = rel(t, a+i+1)
    assert ins.op_str == hex(d) and d in t.fde
    return d


def literal(t, a, i, text):
    ins = op(t, a, i)
    assert ins.mnemonic == 'lea' and 'rip' in ins.op_str and ins.size == 7
    d = rel(t, a+i+3)
    assert t.read(d, len(text)) == text
    print(hex(a), hex(i), hex(d), text.decode())


def collector(t, reader, writing):
    if writing:
        path = (0x2f9, 0x135, 0x257)
        offsets = (0xfe, 0x154, 0x1af, 0x1ea, 0x1d5)
        sites = (0xa7, 0xe1, 0x110, 0x132, 0x14d)
        size = 509
    else:
        path = (0x3f8, 0x135, 0x26e)
        offsets = (0xc8, 0xfd, 0x155, 0x190, 0x17b)
        sites = (0xa7, 0xe1, 0x110, 0x132, 0x147)
        size = 450
    chain = [reader]
    for i in path:
        chain.append(edge(t, chain[-1], i))
    peer = chain[-1]
    assert t.fde[peer] == peer + size
    refs = [edge(t, peer, i) for i in offsets]
    candidates = list(t.bylen[346])
    counts = [len(candidates)]
    for i, d in zip(sites, refs, strict=True):
        candidates = [a for a in candidates if t.read(a+i, 1) == b'\xe8' and rel(t, a+i+1) == d]
        counts.append(len(candidates))
    found, = candidates
    assert [edge(t, found, i) for i in sites] == refs
    print('peer', *map(hex, chain), 'shared', *map(hex, refs), 'pool', *counts, 'selected', hex(found))
    return found


def select(t, spot):
    root = 0x3c13960
    if spot:
        literal(t, root, 0x1062, b'spot_books')
        literal(t, root, 0x1087, b'Books')
        path = (0x109b, 0xef)
        visitor, reader = 0x372a070, 0x31a8300
        assert reader in SPOT
    else:
        literal(t, root, 0x100f, b'perp_dexs')
        literal(t, root, 0x1034, b'PerpDexs')
        path = (0x1048, 0xec, 0xb4, 0xef)
        visitor, reader = 0x3734590, 0x3157750
        assert reader in PERP
    chain = [root]
    for i in (*path, 0x1cc, 0x10d, 0x450):
        chain.append(edge(t, chain[-1], i))
    writer = chain[-1]
    for i, c in zip((0x6d, 0xbd, 0x100, 0x2a8), b'brUu', strict=True):
        literal(t, writer, i, bytes([c]))
    cleanup = edge(t, writer, 0x30c)
    assert edge(t, writer, 0x3e2) == cleanup and t.fde[cleanup] == cleanup + 156
    old = edge(t, cleanup, 0x89)
    current = edge(t, cleanup, 0x3d)
    assert edge(t, cleanup, 0x4e, 'jmp') == old and edge(t, cleanup, 0x7d) == current
    assert t.fde[old] == old + 349 and t.fde[current] == current + 388
    assert edge(t, visitor, 0x194) == reader
    tree = edge(t, cleanup, 0x16)
    assert edge(t, reader, 0x4ed) == tree
    print('writer', *map(hex, chain), 'cleanup', *map(hex, (cleanup, old, current, tree)))
    free, panic = [rel(t, reader+i) for i in (0xa50, 0x1b58)]
    for i in (0xa50, 0x1b58):
        assert t.read(reader+i-2, 2) == b'\xff\x15' and t.rel[rel(t, reader+i)] in t.fde
    resume = rel(t, reader+0x1d95)
    assert t.read(reader+0x1d94, 1) == b'\xe8' and resume == 0x63f0a50
    shared = (free, tree, resume, panic)
    read = edge(t, visitor, 0x1e0)
    write = edge(t, writer, 0x2a)
    return {read: (old, collector(t, reader, False), *shared),
            write: (collector(t, reader, True), current, *shared)}


def main():
    t = census.Target()
    print(census.SHA)
    plans = select(t, True) | select(t, False)
    previous = json.loads((HERE/'previous.json').read_bytes())
    assert set(plans) == {w['start'] for w in previous} == {0x3877250, 0x3877390, 0x38774d0, 0x3877640}
    records, blob = [], bytearray()
    for w in previous:
        a, end = w['start'], w['end']
        assert t.fde[a] == end
        n = end - a
        target = t.read(a, n)
        assert digest(target) == w['target_body_sha256']
        source = w['source']
        raw = Path(source['path']).read_bytes()[source['offset']:][:n]
        assert digest(raw) == source['body_sha256']
        original = json.loads(Path(w['evidence']).read_bytes())
        assert original['target_sha256'] == census.SHA
        row, = [r for r in original['records'] if r['start'] == a]
        fields = [{k: f[k] for k in ('type', 'offset', 'addend', 'symbol')} for f in row['relocations']]
        assert [f['type'] for f in fields] == [4, 4, 9, 4, 4, 9]
        assert all(f['addend'] == -4 for f in fields)
        before = census.byte_progress.compare(raw, target, fields)
        assert before['relocation_qualified']

        def place(plan):
            data = bytearray(raw)
            for f, d in zip(fields, plan, strict=True):
                i = f['offset']
                assert data[i:i+4] == bytes(4)
                struct.pack_into('<i', data, i, d + f['addend'] - a - i)
            return data

        out = place(plans[a])
        assert out == target
        twin, = [x for x in plans if x != a and t.fde[x]-x == n]
        for k in (0, 1):
            wrong = list(plans[a])
            wrong[k] = plans[twin][k]
            assert place(wrong) != target
        for i in range(n):
            bad = out.copy()
            bad[i] ^= 1
            assert bad != target
        for bad in (out[:-1], out+b'\0'):
            try:
                census.byte_progress.compare(bad, target, [])
            except ValueError as error:
                assert 'extent' in str(error)
            else:
                raise AssertionError('bad extent accepted')
        print(hex(a), hex(end), *map(hex, plans[a]), before['raw_equal_bytes'], n)
        records.append(dict(start=a, end=end, source_offset=len(blob), source_body_sha256=digest(out),
                            original=w['evidence'], fields=fields, destinations=plans[a],
                            raw=before['raw_equal_bytes'], placed=n, relocations=[]))
        blob.extend(out)
    print('bytes', sum(r['raw'] for r in records), len(blob), 'rejected 1370 flips, 8 lengths, 8 substitutions')
    doc = dict(target_sha256=census.SHA, records=records)
    for name, data in [('placed.bin', blob), ('comparison.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if '--write' in sys.argv:
            (HERE/name).write_bytes(data)
        assert (HERE/name).read_bytes() == data
    if '--register' in sys.argv:
        register = runpy.run_path(str(ITEMS/'RE-010-i3919-exchange-decoder-links/rebuild.py'))['update_registry']
        register.__globals__['REL'] = str(ITEMS/HERE.name)
        done, skipped = register(previous, records)
        assert len(done) == 4 and not skipped


if __name__ == '__main__':
    main()
