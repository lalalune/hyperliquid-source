"""RE-001 #3914. Discriminate Rust sources of the two JSON digest key readers."""
from collections import Counter
import json
import lzma
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
S = runpy.run_path(str(HERE/'state.py'))
F, T, R, E, C, uc, V, require, encoded = (S[k] for k in ('F','T','R','E','C','uc','V','require','encoded'))
KEYS = (0x1ec5fb0, 0x1e69700)
BUILDS = ('p05walk', 'walk', 'noinline', 'reference')
ARCHIVE = HERE/'keys.json.xz'


def readers(folder, nd, t, tag, scope=KEYS):
    def extract(directory, node, target, follow=None):
        return F['extract'](directory, node, target, follow, selection={tag: scope}, extra=scope,
                            method=S['method'], normalize=S['normalize'])

    doc = extract(folder, nd, t)
    calls = E['extract'](folder, doc, nd, t, tracker=dict(T, extract=extract, callee=C['helper']))
    return dict(parent=doc, calls=calls)


def check_parents(tag, group, nd, t):
    parent = group['parent']
    scope = KEYS if tag == 'p05walk' else S['TRACKERS']+KEYS
    results = []
    for a, key, f, stats, data in V['check_group'](parent, nd, t, tag, scope):
        if a in KEYS:
            require(len(data) == int(F['candidates']()[a]['not_recorded']) == 19, 'key fields')
            addr = nd.i.relative(data[2929]+24)
            desc, = [d[2][0][1] for off, _, _, d in f['fields'] if off == 2929]
            code = t.body(addr, 25)
            literal = addr+18+int.from_bytes(code[14:18], 'little', signed=True)
            require(desc[5]['name'] == 'struct UniqueKeyState' and code[18:23].hex() == 'ba15000000'
                    and nd.i.read(literal, 21) == b'struct UniqueKeyState', 'nested name')
        else:
            S['methods'](nd, t, a, f, data)
        results.append([tag, hex(a), stats['size'], stats['fixed'], stats['raw'], len(data),
                        stats['call'], stats['sites'], stats['methods'], key])
    calls = group['calls']
    tab = E['check'](nd, t, parent, calls, tracker=T, expected=sum(row[6] for row in results))
    return results, tab


MAPS = {
    0x1e68620: (0x2d59b50, 0x281d2d0, 0x27bb980),
    0x1f89dd0: (0x2d736f0, 0x280aea0, 0x27a65b0),
    0x1ec5fb0: (0x2d5aa00, 0x27da670, 0x27c97d0),
    0x1e69700: (0x2d69d40, 0x2804c80, 0x27acee0),
}
VISITORS = [v for _, seq, obj in MAPS.values() for v in (seq, obj)]


def capture(folder, nd, t, tag):
    if tag != 'second':
        return readers(folder, nd, t, tag, KEYS if tag == 'p05walk' else list(MAPS))
    defs = C['Definitions'](folder, tag)
    objs = {o.data: o for o, _, _ in defs.positions}
    links, children = {}, {}

    def resolve(pos, off, expected):
        obj, sec, start, size = pos
        k, idx, add = obj.relocations(sec)[start+off]
        name, dest = defs.resolve(obj, idx)
        require(1 <= off <= size-4 and (k, add) == (4, -4) and expected in name and dest, 'visitor call')
        return dest

    def save(build, key, raw, sym, fields):
        root = (objs[raw.data], *sym[3:6])
        first, other = (658, 1533) if sym[5] == 3689 else (942, 1709)
        reader = resolve(root, first, 'L1Map')
        require(reader == resolve(root, other, 'L1Map'), 'paired calls')
        group = links.setdefault(key, set())
        seq = resolve(reader, 242, 'visit_seq')
        obj = resolve(reader, 566, 'visit_map')
        group.add((F['sha'](encoded(C['helper'](*reader))), seq, obj))

    def parents(directory, node, target, follow=None):
        return F['extract'](directory, node, target, follow, selection={tag: list(MAPS)},
                            method=S['method'], normalize=S['normalize'])

    roots = parents(folder, nd, t, save)
    calls = E['extract'](folder, roots, nd, t, tracker=dict(T, extract=parents, callee=C['helper']))

    def normalize(d):
        S['normalize'](d)
        if d[0] == 'call' and d[1] not in ('memcpy', '_Unwind_Resume', '_rjem_sdallocx'):
            d[1] = '?'

    def visitors(directory, node, target, follow=None):
        return F['extract'](directory, node, target, follow, selection={tag: VISITORS},
                            extra=VISITORS, normalize=normalize)

    def child(build, key, raw, sym, fields):
        pos = (objs[raw.data], *sym[3:6])
        require(children.setdefault(pos, key) == key, 'visitor identity')

    doc = visitors(folder, nd, t, child)
    out = E['extract'](folder, doc, nd, t, tracker=dict(T, extract=visitors, callee=C['helper']))
    graph = {k: sorted((h, children[s], children[m]) for h, s, m in paths) for k, paths in links.items()}
    return dict(parent=roots, calls=calls, visitors=doc, edges=out, paths=graph)


def direct(t, a, off):
    code = t.body(a+off-1, 5)
    require(code[0] == 232 and a+off+4 <= t.fdes[a]['end'], 'call opcode')
    dest = a+off+4+int.from_bytes(code[1:], 'little', signed=True)
    require(dest in t.fdes, 'callee extent')
    return dest


def check_paths(group, nd, t):
    parent, calls = group['parent'], group['calls']
    visitors = group['visitors']
    count = Counter()
    for a, key, f, stats, data in V['check_group'](visitors, nd, t, 'second', VISITORS):
        require(len(data) == 1, 'visitor data')
        count.update(stats)
    print('eight row visitors', dict(sorted(count.items())))
    tab = E['check'](nd, t, visitors, group['edges'], tracker=T, expected=120)
    require(group['paths'].keys() == parent['functions'].keys(), 'path roots')
    for a, (reader, seq, obj) in MAPS.items():
        key = parent['matches'][hex(a)]['key']
        first, other = (658, 1533) if a in KEYS else (942, 1709)
        require(direct(t, a, first) == direct(t, a, other) == reader, 'JSON map')
        require(t.fdes[reader]['end'] == reader+1809 and direct(t, reader, 242) == seq and
                direct(t, reader, 566) == obj, 'two forms')
        source = group['paths'][key]
        require(len(source) == 2 and source[0] == source[1], 'both typed copies')
        h, s, m = source[0]
        require((s, m) == tuple(visitors['matches'][hex(v)]['key'] for v in (seq, obj)), 'visitor crosses')
        for copy in calls['copies'][key]:
            require([d for off, _, d in copy if off in (first, other)] == [h, h], 'map object')
        helper = calls['helpers'][h]
        require(C['compare'](t, reader, helper)[0] == 'extent', 'map remains partial')
        body = bytes.fromhex(helper['code'])
        require(len(body) == 1816 and body[241] == body[565] == 232 and
                [242, 4, -4] in helper['fields'] and [566, 4, -4] in helper['fields'], 'compiled visitors')
        require(body[754:768].hex() == '488b542438488b4424404883fa02' and
                t.body(reader+754, 10).hex() == '837c243802488b442440', 'parse result')
        print(hex(a), hex(reader), '1816 vs 1809', hex(seq), hex(obj))
    return tab


def key_sources(tag, group, nd, t):
    p, e = group['parent'], group['calls']
    keys = {p['matches'][hex(a)]['key'] for a in KEYS}
    key, = keys
    f = p['functions'][key]
    copies = e['copies'][key]
    require(len(copies) == 2, 'two sources')
    types = set()
    for copy in copies:
        by = {off: (name, h) for off, name, h in copy}
        name = by[3546][0]
        require('UniqueKeyState' in name and 'drop_in_place' in name, 'key cleanup')
        if tag == 'p05walk':
            require('..Hash32$C$p05_json..Validator$C$p05_json..NoVoter$C$' in name, 'control')
            types.add('Signature' if '..Signature$' in name else '()')
        else:
            ty, = [ty for ty in ('AbciDigest', 'L1Hash') if '..'+ty+'$C$' in name]
            require('..CValidator$C$alt_state_decode..Validator$C$alt_state_decode..Signature$' in name,
                    'signature row')
            types.add(ty)
        require(by[750] == by[945] and 'QuorumStatus' in by[750][0], 'same quorum reader')
        h = e['helpers'][by[750][1]]
        for a, dest in zip(KEYS, (0x289b4a0, 0x289aae0), strict=True):
            require(direct(t, a, 750) == direct(t, a, 945) == dest, 'variant target')
            require(C['compare'](t, dest, h) == ('extent' if tag == 'p05walk' else 'match', []),
                    'quorum comparison')
    require(types == ({'Signature', '()'} if tag == 'p05walk' else {'AbciDigest', 'L1Hash'}), 'types')
    print(tag, sorted(types), 'quorum', len(h['code'])//2, 'vs 820')
    return f['code'], f['unwind'], [r[:3] for r in f['fields']]


def check(doc, nd, t):
    require(doc.keys() == set(BUILDS) | {'second'}, 'builds')
    rows = ['build\tstart\tbytes\tfixed\traw\tdata\tcalls\tsites\tmethods\tobject']
    links = []
    baseline = None
    for tag in (*BUILDS, 'second'):
        group = doc[tag]
        records, table = check_parents(tag, group, nd, t)
        row = key_sources(tag, group, nd, t)
        if baseline is None:
            baseline = row
        require(row == baseline, 'caller changed')
        rows.extend('\t'.join(map(str, r)) for r in records)
        header, *edges = table.splitlines()
        if not links:
            links.append('build\t'+header)
        links.extend(tag+'\t'+line for line in edges)
    return {'keys.tsv': '\n'.join(rows)+'\n', 'key-edges.tsv': '\n'.join(links)+'\n',
            'key-visitors.tsv': check_paths(doc['second'], nd, t)}


if __name__ == '__main__':
    nd, t = R['N'].Node(R['E'].Image()), uc.load_target()
    doc = json.loads(lzma.decompress(ARCHIVE.read_bytes()))
    if len(sys.argv) == 2:
        folder = Path(sys.argv[1])
        for tag, group in doc.items():
            require(encoded(capture(folder, nd, t, tag)) == encoded(group), 'fresh '+tag)
    for name, text in check(doc, nd, t).items():
        require((HERE/name).read_text() == text, name)
