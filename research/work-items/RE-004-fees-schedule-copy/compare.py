"""Replay the three vote-model functions at their 0x28d12e1 placements."""
import json
from pathlib import Path
import re
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / 'RE-005-i3912-vote-fee-json'
vote = runpy.run_path(str(BASE / 'census.py'))
R = vote['R']
WRAP, READ, DROP = 0x1d73fc0, 0x1e41c80, 0x1daf420
# Old placement to new placement. All occurrences share this translation.
DEST = {
    0x5268f00: 0x1e41c80,
    0x64df508: 0x64df508,
    0x5259050: 0x1d75420,
    0x525c120: 0x1daf420,
    0x64df4a0: 0x64df4a0,
    0x64df4c0: 0x64df4c0,
    0x63f0a50: 0x63f0a50,
    0x525c660: 0x1db9350,
    0x64e08f8: 0x64e08f8,
    0x546fda0: 0x2743610,
    0x9200d4: 0x5cfdd4,
    0x4d43510: 0x22ab8a0,
    0x4d42c50: 0x22ac1c0,
    0x4d42fd0: 0x22a47f0,
    0x4d42710: 0x22a7c40,
    0x4d446d0: 0x22a71e0,
    0x4d44990: 0x22a2a00,
    0x5246190: 0x2474d20,
    0x4d437a0: 0x22aa1d0,
    0x525ca70: 0x1dbe700,
    0x525a7b0: 0x1d77cf0,
    0x525c020: 0x1daeb80,
    0x64a40c8: 0x64203c8,
    0x64a4058: 0x6420058,
    0x4eff9e0: 0x2cf1300,
    0x5257bc0: 0x1d6f1c0,
    0x525a6f0: 0x1d77b70,
    0x525be30: 0x1dac950,
    0x64a4608: 0x6424490,
    0x525a070: 0x1d76fd0,
    0x4effb80: 0x2cf8390,
    0x9202be: 0x5d2c26,
    0x5616320: 0x24a7c50,
    0x43351a: 0x43351a,
    0x4fb3e30: 0x2e31fb0,
    0x9202d0: 0x5d2c38,
    0x4501e0: 0x4501e0,
    0x920265: 0x5d28fc,
    0x920200: 0x5d25b9,
    0x9202a5: 0x5d2c0d,
    0x920270: 0x5d295e,
    0x920299: 0x5d2c01,
    0x5257c40: 0x1d72550,
    0x525b610: 0x1d935a0,
    0x64a41c8: 0x64229e8,
    0x64df520: 0x64df520,
    0x64a4490: 0x6424458,
    0x64df848: 0x64df848,
    0x64a4478: 0x6424440,
    0x525b650: 0x1d94390,
    0x525c410: 0x1db5f00,
}
ROOTS = {0x5258d10: WRAP, 0x5268f00: READ, 0x525c120: DROP}
METHODS = {0x6420058: 0x5c4f180, 0x6424490: 0x2773890}


def replay(folder, im, rel):
    rows, obj, fs = vote['measure'](folder, im, rel)
    assert obj == (BASE/'bodies.bin').read_bytes()
    frozen = json.loads((BASE/'census.json').read_bytes())['records']
    # Check the old symbol spelling separately from Rust and LLVM hashes.
    # Compare both live builds with the full symbols, including all suffixes.
    def spelling(symbol):
        return re.sub(r'(?:17h[0-9a-f]{16}E)?(?:\.llvm\.[0-9]+)?$', '', symbol)

    current = json.loads(json.dumps(rows, sort_keys=True))
    changes = []
    for before, after in zip(frozen, current, strict=True):
        for x, y in [(before, after), *zip(before['edges'], after['edges'], strict=True)]:
            for label in ('symbol', 'method'):
                if label in x:
                    left, right = x.pop(label), y.pop(label)
                    if left != right:
                        assert spelling(left) == spelling(right), (left, right)
                        changes.append((left, right))
    assert frozen == current
    assert len(set(changes)) == len(dict(changes)) == len({y for _, y in changes})
    print('different name occurrences in original placement', len(changes))
    out, used = [], set()
    for old in rows:
        a = ROOTS[old['start']]
        path, code, _ = fs[old['symbol']]
        raw = im.body(a)
        assert len(raw) == len(code) == old['end']-old['start']
        fields = old['relocations']
        report = vote['compare'](code, raw, fields)
        assert report['relocation_qualified']
        edges, linked = [], bytearray(code)
        for f, before in zip(fields, old['edges'], strict=True):
            o, k = f['offset'], f['kind']
            used.add(before['destination'])
            dst = DEST[before['destination']]
            assert f['addend'] == -4 and code[o:o+4] == bytes(4)
            struct.pack_into('<i', linked, o, dst-a-o-4)
            edge = dict(offset=o, symbol=before.get('symbol', before.get('method')), destination=dst, previous=before['destination'])
            edges.append(edge)
            if k == 9:
                assert rel[dst] == before['resolved']
            elif k == 4 or 'symbol' in before:
                if dst == 0x63f0a50:
                    assert before['symbol'] == '_Unwind_Resume'
                    continue
                _, source, refs = fs[before['symbol']]
                body = im.body(dst)
                assert len(source) == len(body)
                check = vote['compare'](source, body, [m for m, _ in refs])
                bad = check['non_relocation_difference_offsets']
                edge.update(size=len(body), differences=bad)
                assert not bad or dst == 0x2474d20, (hex(dst), bad[:5])
            elif 'bytes' in before or 'table' in before:
                kind = 'bytes' if 'bytes' in before else 'table'
                assert R.refers(im, a, o, (kind, before[kind]))
                edge[kind] = before[kind]
            elif 'method' in before:
                fn = METHODS[dst]
                assert im.at(dst, 32) == im.at(before['destination'], 32) and rel[dst+24] == fn
                _, source, refs = fs[before['method']]
                assert vote['compare'](source, im.body(fn), [m for m, _ in refs])['relocation_qualified']
                edge['method'] = fn
            elif 'text' in before:
                assert im.at(dst, 16) == im.at(before['destination'], 16)
                assert im.at(rel[dst], len(before['text'])) == before['text'].encode()
                edge.update(literal=rel[dst], text=before['text'])
            else:
                assert im.at(dst, 24) == im.at(before['destination'], 24)
                assert rel[dst] == rel[before['destination']]
                edge.update(line_column=before['line_column'], path=rel[dst])
        assert linked == raw
        row = dict(symbol=old['symbol'], start=a, end=a+len(raw), source_offset=old['source_offset'],
                   source_sha256=vote['digest'](code), target_hex=raw.hex(),
                   relocations=fields, comparison=report, edges=edges)
        vote['frame'].unwind(im, path, old['symbol'], a)
        vote['controls'](row, im, code)
        for f in fields:
            wrong = bytearray(linked)
            o = f['offset']
            wrong[o:o+4] = im.body(old['start'])[o:o+4]
            assert wrong != raw
        out.append(row)
    assert used == set(DEST)
    return out


def main():
    if not __debug__:
        raise RuntimeError('assertions required')
    a, b = map(Path, sys.argv[1:3])
    assert a.resolve() != b.resolve()
    im = R.Image(R.NODE.read_bytes())
    print('node #115', R.SHA)
    rel = vote['dynamic']()
    for site, dst in [(0x28d12e1, WRAP), (0x1d74009, READ), (0x1d7409e, DROP),
                      (0x1d740cd, DROP), (0x1e430a3, DROP), (0x1e42e76, 0x1d6f1c0),
                      (0x1d6f207, 0x22aa1d0), (0x1e43845, 0x1d72550), (0x1d72591, 0x22a47f0)]:
        assert im.at(site, 1) == b'\xe8' and im.operand(site, 1) == dst
        print(hex(site), im.at(site, 5).hex(), hex(dst))
    rows = replay(a, im, rel)
    assert rows == replay(b, im, rel)
    for r in rows:
        print(hex(r['start']), hex(r['end']), r['comparison']['raw_equal_bytes'], len(r['edges']))
    data = (json.dumps(dict(target_sha256=R.SHA, records=rows), indent=2, sort_keys=True)+'\n').encode()
    file = HERE/'comparison.json'
    if sys.argv[3:] == ['--write']:
        file.write_bytes(data)
    assert file.read_bytes() == data
    print('Two builds. Rejected 8743 single-byte changes, six extent changes and 168 old displacements.')


if __name__ == '__main__':
    main()
