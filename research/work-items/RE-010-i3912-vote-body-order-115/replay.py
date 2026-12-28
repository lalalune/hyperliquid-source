#!/usr/bin/env python3
"""Read modified vote bodies, write both forms and read the compact form back on #115."""
import collections
import copy
import hashlib
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent

MANIFEST_EXTERNAL = frozenset({'../../../src/action-wire/tests/vote_body_115.rs'})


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
    entries = manifest_entries((HERE / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(HERE).as_posix() for p in HERE.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((HERE / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

sys.path.insert(0, str(HERE.parent / 'RE-010-i3912-written-action-bodies'))
from order import W, arrays, read, write

TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CORPUS = HERE.parent / 'RE-005-node115-global-votes/records.tsv'


def pack(v):
    """Small synthetic values. Bytes are already encoded."""
    if isinstance(v, bytes):
        return v
    if v is None:
        return b'\xc0'
    if type(v) is bool:
        return bytes([0xc2 + v])
    if isinstance(v, int):
        assert 0 <= v < 128
        return bytes([v])
    if isinstance(v, str):
        s = v.encode()
        assert len(s) < 32
        return bytes([0xa0 + len(s)]) + s
    assert len(v) < 16
    if isinstance(v, dict):
        return bytes([0x80 + len(v)]) + b''.join(pack(k) + pack(x) for k, x in v.items())
    return bytes([0x90 + len(v)]) + b''.join(map(pack, v))


def vote(key, payload):
    return pack({'type': 'VoteGlobalAction', key: payload})


def replace(obj, items, value):
    kind, body = obj
    if body is items:
        return value
    if kind == 'raw':
        return obj
    return kind, [replace(child, items, value) for child in body]


def changes():
    # Two-entry collections with distinct keys, including the sublists where
    # the original fixture supplied fewer than two entries.
    for line in CORPUS.read_text().splitlines()[1:]:
        word, case, _, named, *_ = line.split('\t')
        sample = {'95': '3', '104': case, '114': case}.get(word, '2')
        if case != sample:
            continue
        obj, end = read(bytes.fromhex(named), 0)
        assert 2 * end == len(named)
        for path, items in arrays(obj):
            if path in ('c h j l n p r s u v w x ww xx BB.i TT.o TT.s WW ggg iii ppp'.split()):
                if path == 'h':
                    items[0][1][1] = ('raw', pack(2))
            elif path.startswith(('LL.', 'YY.O.')) and path.endswith(('keywordToHint', 'keywordToValue')):
                if '[]' in path:
                    if items:
                        continue
                    primary = next(a for p, a in arrays(obj) if p.endswith(path.split('.')[-1]))
                    items.extend(copy.deepcopy(primary))
            elif path not in ('LL.settleQuestion2.outcomeSettlements', 'YY.O.settleQuestion2.outcomeSettlements',
                              'LL.setSubDeployers', 'YY.O.setSubDeployers', 'g.marginTiers'):
                continue
            initial = items[:]
            a, b = initial[:2]
            for label, values in [('reverse', [b, a]), ('repeat', [a, b, a])]:
                items[:] = values
                yield path, label, write(obj)
            if path.endswith('outcomeSettlements'):
                for field in (3, 5, 7, 9):
                    other = copy.deepcopy(a)
                    if field < 7:
                        other[1][field] = ('raw', pack('A'))
                    else:
                        other[1][field][1][0] = ('raw', pack('A'))
                    items[:] = [a, other]
                    yield path, f'tie-{field}', write(obj)
            elif a[0] == 'array' and len(a[1]) == 2:
                entries = [b[1], a[1]]
                for label, pairs in [('map', entries), ('map-repeat', entries + entries[:1])]:
                    keyed = ('map', [item for pair in pairs for item in pair])
                    yield path, label, write(replace(obj, items, keyed))
            items[:] = initial


def controls():
    for label, val in [
        ('two', [{}, []]), ('empty', {'d': {}, 'o': []}), ('reordered', {'o': [], 'd': {}}),
        ('no-o', {'d': {}}), ('no-d', {'o': []}), ('null-o', [{}, None]), ('null-d', [None, []]),
        ('null-s', [{}, [], None]), ('extra', [{}, [], [], 0]), ('short', [{}]),
        ('unknown', {'d': {}, 'o': [], 'x': [1, {}]}), ('unknown-setting', [{'x': 1}, []]),
        ('setting-order', [{'c': True, 'm': 'e'}, []]), ('empty-array', [[], []]),
        ('four', [[None] * 4, []]), ('five', [[None] * 5, []]), ('six', [[None] * 6, []]),
        ('keyed', [{}, {'Z': {'n': 0}, 'A': {'k': True}}, {'nativePx': {}, 'usdtUsdcPx': {'c': False}}]),
        ('mixed', [[None] * 5, [['Z', {'m': 'a'}], ['A', [None] * 5]]]),
        ('repeat', [{}, [['A', {}], ['B', {}], ['A', {'n': 2}]]]),
        ('duplicate-d', b'\x83\xa1d\x80\xa1d\x80\xa1o\x90'),
        ('duplicate-m', [b'\x82\xa1m\xc0\xa1m\xc0', []]), ('flag-int', [{'c': 0}, []]),
        ('ordinal', {0: {0: 'a', 1: 1}, 1: []}), ('unknown-ordinal', [{5: 1}, []]),
        ('scalar-int', [{}, [], [[0, {}]]]), ('scalar-other', [{}, [], [['bad', {}]]]),
    ]:
        yield 'TT', label, vote('TT', val)
    for label, val in [('zero', 0), ('one', 1), ('max', b'\xce\xff\xff\xff\xff'),
                       ('overflow', b'\xcf\x00\x00\x00\x01\x00\x00\x00\x00')]:
        yield 'h', label, vote('h', [['A', val]])
    for key in ('n', 'p'):
        yield key, 'repeat-different', vote(key, [['Z', True], ['A', False], ['Z', False]])
        yield key, 'prefix', vote(key, {'π': True, 'AB': True, 'A': False, 'z': False})
    yield 'ww', 'numeric', vote('ww', [[b'\xcd\x01\x00', True], [127, False], [1, True]])


def multi():
    # Synthetic MultiSig framing only. No signatures or admission decision.
    for label, child in [
        ('reverse', vote('n', [['Z', True], ['A', False]])),
        ('map', vote('n', {'A': True, 'B': False})),
        ('repeat', vote('n', [['A', True], ['A', False]])),
        ('omitted', vote('TT', [{}, []])),
        ('zero', vote('h', [['A', 0]])),
    ]:
        outer = {
            'type': 'multiSig', 'signatureChainId': '0x1', 'signatures': [],
            'payload': {'multiSigUser': b'\xd9\x2a0x' + b'11' * 20,
                        'outerSigner': b'\xd9\x2a0x' + b'22' * 20,
                        'action': child}
        }
        yield 'multiSig', label, pack(outer)


def main():
    image = W.X.load_image()
    W.need(hashlib.sha256(image.blob).hexdigest() == TARGET, 'wrong node')
    rows = ['path\tchange\tinput\ttag\twritten\tnamed']
    counts = collections.Counter()
    for path, change, raw in [*changes(), *controls(), *multi()]:
        tag, written, named = W.run(image, raw)
        counts[hex(tag)] += 1
        rows.append('\t'.join([path, change, raw.hex(), hex(tag), written.hex() or '-', named.hex() or '-']))
    out = HERE / 'vectors.tsv'
    data = '\n'.join(rows) + '\n'
    if '--write' in sys.argv:
        out.write_text(data)
    W.need(data == out.read_text(), 'vectors differ')
    print(TARGET, len(rows) - 1, dict(counts))


if __name__ == '__main__':
    check_manifest()
    main()
