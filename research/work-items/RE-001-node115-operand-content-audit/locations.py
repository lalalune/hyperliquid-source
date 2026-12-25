#!/usr/bin/env python3
"""The fields of the class "only a path or line difference": is the panic Location of #115 (path, line, column) reproduced from a source?

--collect  registry data windows + findings -> locations.tsv (whole registry: run it through work/four/heavy.sh)
--check    every state again: the cited window's bytes, the compiled contents and the library sources against #115
"""
import collections, json, lzma, re, struct, sys
from pathlib import Path
import lib, node as N, engine as E
HERE = Path(__file__).resolve().parent; PACK = HERE if (HERE / 'notable.tsv').exists() else HERE / 'packet'
HEAD = 'address\tpath of #115\tline\tcolumn\tfields by component\tstate\tsource text at the place\tdata window\tsource\toffset\n'
SAME, EMITTED, SITE, PROBE = ('the harness compiled this library source: same file, line and column', 'emitted by another compiled build of the audit',
                              'the unmodified library source has the panic there', 'probe only: open')
# Data packets that compiled the panicking operation of a library, not a call at chosen coordinates.
OPERATION = {'RE-006-node115-transport-4of4-dec24-data-wave8': 'compiled from bincode 2.0.1 with one line split to reach line 171: open',
             'RE-005-i3907-serialization-diagnostic-objects': 'compiled from bincode 2.0.1 with one line split to reach line 171: open'}
# A packet that lays matched functions out so that the panicking text stands at the line and column of #115; its table names the Locations that come out.
LAID = 'RE-006-node115-transport-4of4-dec24-source-positions'; MATCHED = 'a matched function gives it, laid out at the line and column of #115 (%s)' % LAID
_f = lib.ROOT / 'research/work-items' / LAID / 'locations.tsv'; LAID_OUT = {tuple(l.split('\t')[:4]) for l in _f.read_text().splitlines()[1:]} if _f.exists() else set()
# Releases whose unmodified source is in this repository and has the panic sites that #115 names; the harnesses of these fields use others.
RELEASES = {'serde_json': 'src/global-constants/vendor/serde_json-1.0.152', 'indexmap': 'src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0',
            'tokio': 'src/net-utils/vendor/tokio-1.53.1', 'rmp-serde': 'src/node-runtime/vendor/rmp-serde-1.3.0', 'serde_core': 'src/node-runtime/vendor/serde_core-1.0.229',
            'lz4_flex': 'research/work-items/RE-006-node115-transport-4of4-dec24-data-wave2/harness/vendor/lz4_flex-0.11.6',
            'primitive-types': 'src/node115-risk-outcome-rmp/vendor/primitive-types-0.12.2'}
PANICS = re.compile(r'assert!|unreachable!|unwrap\(|context::defer\(|self\.(index|current_indent|count) [-+]= 1|self\.as_entries\(\)\[i\]|depth_count!|input_len \* 110|prepend_size_num_bytes \+ compressed_len|impl_uint_serde!\(U256')
BODY = re.compile(r'pub async fn .*\{$')     # an async fn that is polled after its end names its opening brace


def site(path, line, column):
    name, _, inner = path.partition('/z_vendor/')[2].partition('/')
    if name not in RELEASES: return ''
    lines = (lib.ROOT / RELEASES[name] / inner).read_text().split('\n')
    if line > len(lines) or column > len(lines[line - 1]): return ''
    text = lines[line - 1]; here = text[column - 1:]
    return text.strip()[:70] if PANICS.match(here) or here == '{' and BODY.search(text) or here.startswith('.unwrap()') else ''


def tail(path): return re.sub(r'^.*?/(?:z_vendor|vendor|index\.crates\.io-\w+)/([A-Za-z_-]+?)(?:-\d[\w.]*)?/src/', r'\1/src/', path)


def groups():
    """{address: (fields by component, all harness Locations agree in file, line and column)} and the Locations of the equal fields."""
    g, agree, seen = collections.defaultdict(collections.Counter), collections.defaultdict(lambda: True), set()
    for l in lzma.decompress((PACK / 'findings.tsv.xz').read_bytes()).decode().splitlines()[1:]:
        x = l.split('\t'); va, held = x[3].split(' ', 1)
        if x[4] == N.EQUAL and x[2].startswith('Location ') and x[2] == held and x[6].startswith('rebuilt'): seen.add(held[9:])
        if x[4] == N.PATHLINE:
            g[int(va, 16)][x[5]] += 1
            if not (x[2].startswith('Location ') and 'z_vendor' in held and tail(x[2][9:]) == tail(held[9:])): agree[int(va, 16)] = False
    return {va: (c, agree[va]) for va, c in g.items()}, seen


def facts(nd, va, agree, seen, source, offset):
    path, line, col = nd.loc(va); raw = (lib.ROOT / source).read_bytes()[offset:offset + 24]
    if raw != nd.i.read(va, 24) or raw[8:] != struct.pack('<QII', len(path.encode()), line, col): raise SystemExit('locations: %#x: the cited bytes differ' % va)
    text = site(path, line, col)
    return path, line, col, SAME if agree else EMITTED if '%s:%d:%d' % (path, line, col) in seen else SITE if text else MATCHED if (hex(va), path, str(line), str(col)) in LAID_OUT else OPERATION.get(source.split('/')[2], PROBE), text


def collect():
    import byte_progress as bp
    nd = N.Node(E.Image()); g, seen = groups(); hit = {}
    for q in ('research/byte-windows.json', 'research/data-windows.json'):
        for w in bp.load_registry(lib.ROOT, q).get('data_windows', []):
            if w['target'] == 'node115' and w['size'] >= 24:
                for va in g:
                    if w['address'] <= va <= w['address'] + w['size'] - 24: hit.setdefault(va, w)
    out = []
    for va in sorted(g):
        w = hit[va]; s = w['source']; o = s['offset'] + va - w['address']; path, line, col, state, text = facts(nd, va, g[va][1], seen, s['path'], o)
        out.append([hex(va), path, line, col, ' '.join('%s:%d' % x for x in sorted(g[va][0].items())), state, text, w['id'], s['path'], o])
    (PACK / 'locations.tsv').write_text(HEAD + ''.join('\t'.join(map(str, r)) + '\n' for r in out)); summary(out)


def summary(out):
    n = collections.Counter(); c = collections.defaultdict(collections.Counter)
    for r in out:
        for x in r[4].split(): k, v = x.split(':'); n[r[5]] += int(v); c[r[5]][k] += int(v)
    print('locations: %d addresses, %d fields' % (len(out), sum(n.values())))
    for k, v in n.most_common(): print('  %5d  %s  %s' % (v, k, dict(sorted(c[k].items()))))


def check():
    nd = N.Node(E.Image()); g, seen = groups(); out = []
    for l in (PACK / 'locations.tsv').read_text().splitlines()[1:]:
        r = l.split('\t'); va = int(r[0], 16); fields, agree = g.pop(va)
        if r[4] != ' '.join('%s:%d' % x for x in sorted(fields.items())): raise SystemExit('locations: %s: another number of fields' % r[0])
        if [str(x) for x in facts(nd, va, agree, seen, r[8], int(r[9]))] != [r[1], r[2], r[3], r[5], r[6]]: raise SystemExit('locations: %s is stale' % r[0])
        if r[5] == SITE and (site(r[1], int(r[2]) + 1, int(r[3])) == r[6] or site(r[1], int(r[2]), 1)): raise SystemExit('locations: control accepted: %s' % r[0])
        out.append(r)
    if g: raise SystemExit('locations: %d addresses are missing' % len(g))
    summary(out)


if __name__ == '__main__': collect() if '--collect' in sys.argv else check()
