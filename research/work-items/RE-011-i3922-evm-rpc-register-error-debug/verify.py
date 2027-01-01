"""Check the committed compiled functions against node #115 (offline, no build).

verify.py          compare with records.json
verify.py --write  regenerate records.json
"""
import collections, hashlib, json, sys
from link import HERE, Linker, load, place, plain
from target import Target

def _strict_object_pairs_263_2304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj




def rows(T, N, blob, addresses):
    L = Linker(T, N, blob)
    out = []
    placed = place(L, addresses)
    for a in addresses:
        good = [(n, refs) for n, ok, refs in placed[a] if ok]
        if not good:
            continue
        n, refs = max(good, key=lambda g: (sum(s[0] == 'equal' for _, s in g[1]), -g[0]))
        d = N[n]
        out.append({
            'start': a, 'end': a + d['size'],
            'target_body_sha256': hashlib.sha256(T.bytes(a, d['size'])).hexdigest(),
            'source_offset': d['offset'], 'source_body_sha256': d['sha256'],
            'symbols': sorted({plain(N[g[0]]['name']) for g in good}),
            'relocations': [{'offset': r[0], 'kind': r[6], 'form': r[1], 'addend': r[2], 'symbol': r[3],
                             'target': s[1] if isinstance(s[1], (int, type(None))) else None,
                             'import': s[1][7:] if isinstance(s[1], str) else None,
                             'result': s[0]} for r, s in refs]})
    return out


def controls(T, N, blob, addresses, good):
    """Each edit of our own compiled data must lose functions; none may be unnoticed."""
    base, res = len(good), []

    def lost(nodes, b):
        return base - len(rows(T, nodes, b, addresses))

    loc = collections.Counter(q['symbol'] for r in good for q in r['relocations'])
    i = max((i for i, d in enumerate(N) if not d['code'] and d['size'] == 24 and len(d['relocations']) == 1),
            key=lambda i: loc[N[i]['name']], default=None)
    if i is not None and loc[N[i]['name']]:
        b = bytearray(blob)
        b[N[i]['offset'] + 16] ^= 1
        res.append(('panic line number changed by one', lost(N, bytes(b))))
        s = N[i]['relocations'][0][4]
        b = bytearray(blob)
        b[N[s]['offset'] + 1] ^= 1
        res.append(('one character of a source path changed', lost(N, bytes(b))))
    for r in good:
        f = next(d for d in N if d['code'] and d['offset'] == r['source_offset'])
        k = next((k for k, x in enumerate(f['relocations']) if x[1] == 'pc32' and x[4] is not None), None)
        if k is not None:
            M = json.loads(json.dumps(N), object_pairs_hook=_strict_object_pairs_263_2304)
            g = next(d for d in M if d['code'] and d['offset'] == r['source_offset'])
            g['relocations'][k][5] += 8
            res.append(('one call reference moved by eight bytes', lost(M, blob)))
            break
    f = next(d for d in N if d['code'] and d['offset'] == good[0]['source_offset'])
    b = bytearray(blob)
    b[f['offset']] ^= 1
    res.append(('one code byte changed', lost(N, bytes(b))))
    M = json.loads(json.dumps(N), object_pairs_hook=_strict_object_pairs_263_2304)
    hit = next((d for r in good for d in M if d['code'] and d['offset'] == r['source_offset']
                and len({q[4] for q in d['relocations'] if q[4] is not None and q[4] >= 0 and not N[q[4]]['code']}) > 1), None)
    if hit is None:
        return res
    q = [x for x in hit['relocations'] if x[4] is not None and x[4] >= 0 and not N[x[4]]['code']]
    other = next(x for x in q if N[x[4]]['sha256'] != N[q[0][4]]['sha256'])
    q[0][4], other[4] = other[4], q[0][4]
    res.append(('two data references swapped', lost(M, blob)))
    return res


def main():
    T = Target()
    N, blob = load()
    for d in N:
        assert hashlib.sha256(blob[d['offset']:][:d['size']]).hexdigest() == d['sha256']
    path = HERE + '/records.json'
    addresses = [int(x.split()[0], 16) for x in open(HERE + '/addresses.txt')]
    got = rows(T, N, blob, addresses)
    if '--write' in sys.argv:
        with open(path, 'w') as f:
            f.write('{"records":[\n' + ',\n'.join(json.dumps(r, separators=(',', ':')) for r in got) + '\n]}\n')
    assert json.load(open(path), object_pairs_hook=_strict_object_pairs_263_2304)['records'] == got, 'records.json is not reproduced'
    c = collections.Counter(q['result'] for r in got for q in r['relocations'])
    raw = sum(not r['relocations'] for r in got)
    print('functions', len(got), 'of', len(addresses), 'bytes', sum(r['end'] - r['start'] for r in got))
    print('relocations', sum(c.values()), dict(sorted(c.items())), '| functions without any', raw)
    full = [r for r in got if all(q['result'] == 'equal' for q in r['relocations'])]
    print('functions with every reference equal', len(full), 'bytes', sum(r['end'] - r['start'] for r in full))
    print('functions with more than one equal instance', sum(len(r['symbols']) > 1 for r in got))
    for what, n in controls(T, N, blob, addresses, got):
        print('control:', what, '-> functions lost', n)
        assert n > 0
    print('ok')


if __name__ == '__main__':
    main()
