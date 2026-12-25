#!/usr/bin/env python3
"""The fields of the class "only a path or line difference": which data window on main was compiled with the path, line and column of #115?

--collect  registry data windows + notable.tsv -> locations.tsv (whole registry: run it through work/four/heavy.sh)
--check    every cited window again: its compiled bytes against #115, the path of the Location in the files of its packet, and the field counts
"""
import collections, struct, sys
from pathlib import Path
import lib, node as N, engine as E
HERE = Path(__file__).resolve().parent; PACK = HERE if (HERE / 'notable.tsv').exists() else HERE / 'packet'
HEAD = 'address\tpath of #115\tline\tcolumn\tfields by component\tdata window\tsource\toffset\tpath text\tsource kind\n'


def groups():
    g = collections.defaultdict(collections.Counter)
    for l in (PACK / 'notable.tsv').read_text().splitlines()[1:]:
        x = l.split('\t')
        if x[4] == N.PATHLINE: g[int(x[3].split(' ', 1)[0], 16)][x[5]] += 1
    return g


def path_text(source, path):
    """Is the whole path written in a file of the packet, or in none of them?"""
    for f in sorted((lib.ROOT / source).parent.rglob('*')):
        if f.is_file() and f.stat().st_size < 8e6 and path.encode() in f.read_bytes(): return 'recorded'
    return 'only its length'


def facts(nd, va, source, offset):
    path, line, col = nd.loc(va); raw = (lib.ROOT / source).read_bytes()[offset:offset + 24]
    if raw != nd.i.read(va, 24) or raw[8:] != struct.pack('<QII', len(path.encode()), line, col): raise SystemExit('locations: %#x: the cited bytes differ' % va)
    return path, line, col


def collect():
    import byte_progress as bp
    nd = N.Node(E.Image()); g = groups(); hit = {}
    for q in ('research/byte-windows.json', 'research/data-windows.json'):
        for w in bp.load_registry(lib.ROOT, q).get('data_windows', []):
            if w['target'] == 'node115' and w['size'] >= 24:
                for va in g:
                    if w['address'] <= va <= w['address'] + w['size'] - 24: hit.setdefault(va, w)
    out = []
    for va in sorted(g):
        w = hit.get(va); by = ' '.join('%s:%d' % x for x in sorted(g[va].items())); path, line, col = nd.loc(va)
        if w is None: out.append((hex(va), path, line, col, by, '-', '-', '-', '-', 'open')); continue
        s = w['source']; o = s['offset'] + va - w['address']; facts(nd, va, s['path'], o)
        out.append((hex(va), path, line, col, by, w['id'], s['path'], o, path_text(s['path'], path), w['source_kind']))
    (PACK / 'locations.tsv').write_text(HEAD + ''.join('\t'.join(map(str, r)) + '\n' for r in out)); summary(out)


def summary(out):
    n = collections.Counter()
    for r in out: n['open' if r[5] == '-' else r[8]] += sum(int(x.split(':')[1]) for x in r[4].split())
    print('locations: %d addresses, fields by the state of the path: %s' % (len(out), dict(n)))


def check():
    nd = N.Node(E.Image()); g = groups(); out = []
    for l in (PACK / 'locations.tsv').read_text().splitlines()[1:]:
        r = l.split('\t'); va = int(r[0], 16)
        if r[4] != ' '.join('%s:%d' % x for x in sorted(g.pop(va, {}).items())): raise SystemExit('locations: %s: another number of fields' % r[0])
        if r[5] != '-':
            if facts(nd, va, r[6], int(r[7])) != (r[1], int(r[2]), int(r[3])) or path_text(r[6], r[1]) != r[8]: raise SystemExit('locations: %s is stale' % r[0])
            raw = bytearray(nd.i.read(va, 24)); raw[16] ^= 1
            if bytes(raw) == (lib.ROOT / r[6]).read_bytes()[int(r[7]):][:24]: raise SystemExit('locations: control accepted')
        out.append(r)
    if g: raise SystemExit('locations: %d addresses are missing' % len(g))
    summary(out)


if __name__ == '__main__': collect() if '--collect' in sys.argv else check()
