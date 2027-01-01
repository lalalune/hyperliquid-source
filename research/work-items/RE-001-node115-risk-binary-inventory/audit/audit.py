#!/usr/bin/env python3
"""Does the compiled object behind a registry row hold, at every data operand, what #115 holds at the address the operand reaches?

--collect   captures (caps/) + packets + registry + #115 -> evidence.json.xz, findings.tsv.xz, notable.tsv, reuse.tsv, counts.json
--check     judge the stored compiled contents against #115 again, compare every class, then run the controls
"""
import collections, gzip, hashlib, json, lzma, os, struct, sys
from pathlib import Path
import lib, node as N, records, engine as E
from origin import rows, origin, COMP
HERE = Path(__file__).resolve().parent
SOURCE = 'read in the harness source, not compiled'
AT = 'at the symbol, operand +%d'
READ = 'the %d bytes that the instruction reads'
TEMPLATE = 'the %d bytes of the format template, which ends itself; the record goes on into its neighbours'
WIDTH = {'movsd': 8, 'addsd': 8, 'subsd': 8, 'mulsd': 8, 'divsd': 8, 'ucomisd': 8, 'maxsd': 8, 'minsd': 8, 'movss': 4, 'mulss': 4, 'addss': 4, 'divss': 4, 'ucomiss': 4}
DATA = ('.rodata', '.data.rel.ro', '.data', '.bss')


def tail_same(nd, d, va):
    """A recorded Location whose path is the build's: file name, line and column count."""
    have = nd.loc(va)
    if not have: return N.DIFFERS, 'not a Location'
    if have[1:] == (d[2], d[3]) and have[0] == d[1]: return N.EQUAL, ''
    if have[1:] == (d[2], d[3]) and not d[1]: return N.EQUAL, 'path not recorded'
    if have[1:] == (d[2], d[3]) and have[0].endswith(d[1]): return N.EQUAL, 'only the end of the path recorded'
    return N.PATHLINE, 'Location'


def named(nd, d, va):
    """A text read in the harness source: at the address itself, or behind the first pointer there with its length."""
    if d[1] == 'key': return N.PLACE, d[2][0]
    if d[1] == 'absent': return N.OPEN, ''
    p = nd.i.relative(va)
    for t in d[2]:
        t = t.encode()
        if nd.read(va, len(t)) == t or p is not None and nd.read(p, len(t)) == t and nd.read(va + 8, 8) == struct.pack('<Q', len(t)): return N.EQUAL, SOURCE
    return N.DIFFERS, SOURCE


def judge(nd, d, va, start): return tail_same(nd, d, va) if d[0] == 'tail' else named(nd, d, va) if d[0] == 'named' else nd.judge(d, va, start)


def recorded(nd, d, addend, va, tail, start, mn=''):
    """A packet may record the bytes at the symbol, and the operand reach past its start."""
    r = judge(nd, d, va, start)
    if r[0] != N.EQUAL and addend + tail > 0:
        r2 = judge(nd, d, va - addend - tail, start)
        if r2[0] == N.EQUAL: return r2[0], AT % (addend + tail)
    size = WIDTH.get(mn)
    if r[0] == N.DIFFERS and d[0] == 'bytes' and size and len(d[1]) > 2 * size and nd.read(va, size) == bytes.fromhex(d[1])[:size]: return N.EQUAL, READ % size
    if r[0] == N.DIFFERS and d[0] == 'bytes' and (size := template(bytes.fromhex(d[1]))) and nd.read(va, size) == bytes.fromhex(d[1])[:size]: return N.EQUAL, TEMPLATE % size
    if r[0] == N.DIFFERS and d[0] == 'bytes' and nd.i.section(va) == '.data.rel.ro' and not lib.printable(bytes.fromhex(d[1])):
        return N.OPEN, 'the record leaves out the pointers of the object'
    return r


def template(raw):
    """Length of a core::fmt template at the start of raw: literals with their length in front, plain arguments (0xc0), and a zero byte at the end; or None."""
    at = args = 0
    while at < len(raw):
        if raw[at] == 0: return at + 1 if args else None
        if raw[at] == 0xc0: args += 1; at += 1
        elif raw[at] < 0x80: at += 1 + raw[at]
        else: return None


def text(d):
    if d[0] == 'named': return ' or '.join(json.dumps(t, sort_keys=True) for t in d[2]) if d[1] == 'text' else d[2][0]
    return 'Location %s:%d:%d' % tuple(d[1:]) if d[0] == 'tail' else lib.show(d)


def captures():
    """{window: [(tag, symbol, {offset: descriptor})]}"""
    out = collections.defaultdict(list)
    for f in sorted(Path(os.environ.get('CAPS', HERE / 'caps')).glob('*.json.gz')):
        c = json.loads(gzip.decompress(f.read_bytes())); sets = [{o: d for o, _, d in s} for s in c['fields']]
        for a, hits in c['hits'].items():
            for sym, i in hits: out[int(a)].append((c['tag'], sym, sets[i]))
    return out


def tags():
    """{tag: packets whose sources the build compiles}"""
    out = json.loads((HERE / 'tags.json').read_text()) if (HERE / 'tags.json').exists() else {}
    return collections.defaultdict(list, out)


def data_operands(nd, w):
    a, n = w['start'], w['end'] - w['start']; code = nd.i.read(a, n)
    for off, (form, end, mn) in sorted(E.decode(code, a)[0].items()):
        if form == 'rip':
            va = a + end + struct.unpack_from('<i', code, off)[0]
            if nd.i.section(va) in DATA: yield off, va, end - off, mn


def run():
    nd = N.Node(E.Image()); W, _ = rows(); R = records.harvest(W); C = captures(); T = tags(); have = {w['start']: w for w in W}
    PL = records.placed(nd, lambda s: {o: v for o, v, *_ in data_operands(nd, have[s])} if s in have else {})
    SAID, _ = records.verdicts(nd, W, lambda s: {o: v for o, v, *_ in data_operands(nd, have[s])})
    XX = records.sourced(W); BY = records.by_source(); out = []
    for w in W:
        a = w['start']; org, chain, _ = origin(w); ops = list(data_operands(nd, w))
        if not ops: continue
        best = None
        for tag, sym, fl in C.get(a, ()):
            cited = org in T[tag] or bool(set(chain) & set(T[tag])) or tag.startswith('tr-') and tag[3:] not in ('ser2', 'ser3') and w['end'] - w['start'] >= 60
            res = {off: (judge(nd, fl[off], va, a) if off in fl else (N.OPEN, 'no relocation in the build')) for off, va, _, _ in ops}
            score = (not cited, sum(N.RANK[r[0]] ** 2 for r in res.values()))
            if best is None or score < best[0]: best = score, tag, sym, fl, res, cited
        for off, va, tail, mn in ops:
            rec = R.get(a, {}).get(off)
            pick = None
            if best and best[5]: pick = best[4][off] + (best[3].get(off), 'rebuilt: ' + best[1])
            if (pick is None or pick[0] == N.OPEN) and rec:
                got = [recorded(nd, d, add, va, tail, a, mn) + (d, 'record: ' + p) for p, _, d, add in rec]
                pick = min(got, key=lambda g: N.RANK[g[0]] if g[0] != N.OPEN else 9)
            if (pick is None or pick[0] == N.OPEN) and best and not best[5] and best[4][off][0] == N.EQUAL:
                pick = best[4][off] + (best[3].get(off), 'rebuilt elsewhere: ' + best[1])
            if (pick is None or pick[0] == N.OPEN) and off in PL.get(a, {}):
                p, d = PL[a][off]; r = judge(nd, d, va, a)
                if r[0] == N.EQUAL: pick = r + (d, 'placed: ' + p)
            if (pick is None or pick[0] == N.OPEN) and off in SAID.get(a, {}):
                d = ['said', 'equal', 'its census refuses a window with another constant or jump table']; r = judge(nd, d, va, a); pick = r + (d, 'record: ' + SAID[a][off])
            if (pick is None or pick[0] == N.OPEN) and a in XX and XX[a][0] == off: pick = judge(nd, XX[a][1], va, a) + XX[a][1:]
            if (pick is None or pick[0] == N.OPEN) and off in BY.get(a, {}):
                d, basis, why = BY[a][off]; r = judge(nd, d, va, a); pick = r[0], '; '.join(x for x in (r[1], why) if x), d, basis
            pick = pick or (N.OPEN, 'no content recorded, no build captured', None, '-')
            out.append(dict(window=a, component=w['component'], scope=w['scope'], field=off, va=va, cls=pick[0], note=pick[1], compiled=text(pick[2]) if pick[2] else '-', node=nd.show(va), basis=pick[3], origin=org, id=w['id'], d=pick[2]))
    return nd, W, out


def informative(nd, r):
    import reuse
    return r['cls'] == N.EQUAL and r['basis'].startswith(('record', 'rebuilt:')) and reuse.text_of(nd, r['va'])


HEAD = 'window\tfield\tcompiled content\tnode content\tclass\tcomponent\tbasis\tnote\torigin\n'


def line(r):
    return '\t'.join([hex(r['window']), '+%d' % r['field'], r['compiled'][:300], ('%#x ' % r['va']) + r['node'][:300], r['cls'], r['component'], r['basis'], r['note'], r['origin']]).replace('\n', ' ') + '\n'


def counts(out):
    c = collections.defaultdict(collections.Counter); w = collections.defaultdict(lambda: collections.defaultdict(set))
    for r in out: c[r['component']][r['cls']] += 1; w[r['component']][r['cls']].add(r['window'])
    return {k: {x: {'fields': n, 'windows': len(w[k][x])} for x, n in sorted(v.items())} for k, v in sorted(c.items())}


def whole(W, out):
    """{component: [windows, windows with no data operand, windows whose operands are all equal]}"""
    c = collections.defaultdict(lambda: [0, 0, 0]); by = collections.defaultdict(set)
    for r in out: by[r['window']].add(r['cls'])
    for w in W:
        x, k = c[w['component']], by.get(w['start']); x[0] += 1; x[1] += k is None; x[2] += k == {N.EQUAL}
    return {k: dict(zip(('windows', 'no data operand', 'all equal'), v)) for k, v in sorted(c.items())}


def collect(have=None, pack=HERE):
    import reuse
    nd, W, out = have or run(); W = [w for w in W if w['component'] in COMP]; out = [r for r in out if r['component'] in COMP]
    for r in out: r['d'] = lib.clean(r['d']); r['compiled'] = text(r['d']) if r['d'] else '-'
    out.sort(key=lambda r: (r['window'], r['field']))
    own = collections.Counter(r['window'] for r in out if informative(nd, r))
    table_text = HEAD + ''.join(map(line, out))
    (pack / 'findings.tsv.xz').write_bytes(lzma.compress(table_text.encode(), preset=9))
    (pack / 'notable.tsv').write_text(HEAD + ''.join(line(r) for r in out if r['cls'] in (N.DIFFERS, N.PLACE, N.PATHLINE)))
    table, index, basis, wins = [], {}, {}, []
    by = collections.defaultdict(list)
    for r in out: by[r['window']].append(r)
    for w in sorted(W, key=lambda w: w['start']):
        fields = []
        for r in by[w['start']]:
            key = json.dumps(r['d'], sort_keys=True)
            if key not in index: index[key] = len(table); table.append(r['d'])
            fields.append([r['field'], index[key], basis.setdefault(r['basis'], len(basis)), r['cls'], r['note']])
        wins.append({'start': w['start'], 'end': w['end'], 'id': w['id'], 'component': w['component'], 'scope': w['scope'], 'target_body_sha256': w['target_body_sha256'],
                     'origin': origin(w)[0], 'row_source': w['source']['path'], 'fields': fields})
    doc = {'target_sha256': E.SHA256, 'basis': list(basis), 'contents': table, 'windows': wins}
    (pack / 'evidence.json.xz').write_bytes(lzma.compress(json.dumps(doc, separators=(',', ':'), sort_keys=True).encode(), preset=9))
    _, copies = reuse.run(nd, own, W); reuse.write(copies, pack / 'reuse.tsv')
    left = collections.Counter(r['origin'] for r in out if r['cls'] == N.OPEN)
    kinds = collections.defaultdict(collections.Counter)
    for w, _, _, _, v in copies: kinds[w['component']][v] += 1
    (pack / 'counts.json').write_text(json.dumps({'windows': dict(sorted(collections.Counter(w['component'] for w in W).items())), 'whole': whole(W, out), 'fields': counts(out),
        'fields_by_scope': {s: counts([r for r in out if r['scope'] == s]) for s in ('registered', 'inventory')},
        'windows_by_scope': {s: dict(sorted(collections.Counter(w['component'] for w in W if w['scope'] == s).items())) for s in ('registered', 'inventory')},
        'reused_bodies': {k: dict(sorted(v.items())) for k, v in sorted(kinds.items())}, 'not_recorded_by_origin': left.most_common()}, indent=1, sort_keys=True) + '\n')
    print(json.dumps(counts(out), indent=1, sort_keys=True)); print(json.dumps(kinds, indent=1, sort_keys=True))


def again(nd, d, note, va, tail, start):
    """The stored content judged again, with nothing else than #115 beside it."""
    if note.startswith(AT[:22]): va -= int(note.rsplit('+', 1)[1])
    if note.startswith(READ[:4]) and d[0] == 'bytes': d = ['bytes', d[1][:2 * int(note.split()[1])]]
    return judge(nd, d, va, start)


def check():
    here = Path(__file__).resolve().parent
    nd = N.Node(E.Image()); doc = json.loads(lzma.decompress((here / 'evidence.json.xz').read_bytes())); T = doc['contents']
    if doc['target_sha256'] != E.SHA256: raise SystemExit('audit: another node')
    n = collections.Counter(); out = []; good = []
    for w in doc['windows']:
        a = w['start']
        if hashlib.sha256(nd.i.read(a, w['end'] - a)).hexdigest() != w['target_body_sha256']: raise SystemExit('audit: %#x: another body' % a)
        ops = list(data_operands(nd, w))
        if [o[0] for o in ops] != [f[0] for f in w['fields']]: raise SystemExit('audit: %#x: the list of data operands is not complete' % a)
        for (off, va, tail, _), (_, i, b, cls, note) in zip(ops, w['fields']):
            d = T[i]
            if cls != N.OPEN:
                r = again(nd, d, note, va, tail, a)
                if d[0] == 'named' and d[1] == 'text' and note.split(';')[0] != SOURCE: raise SystemExit('audit: %#x+%d: note' % (a, off))
                if r[0] != cls: raise SystemExit('audit: %#x+%d: stored %s, now %s' % (a, off, cls, r[0]))
                n['judged again'] += 1
                if cls == N.EQUAL: good.append((d, note, va, tail, a))
            elif d is not None: n['stored content without a verdict'] += 1
            else: n['nothing stored'] += 1
            out.append(dict(window=a, component=w['component'], scope=w['scope'], field=off, va=va, cls=cls, note=note, compiled=text(d) if d else '-', node=nd.show(va), basis=doc['basis'][b], origin=w['origin']))
    if HEAD + ''.join(map(line, out)) != lzma.decompress((here / 'findings.tsv.xz').read_bytes()).decode(): raise SystemExit('audit: findings.tsv.xz is stale')
    kept = json.loads((here / 'counts.json').read_text())
    if counts(out) != kept['fields'] or whole(doc['windows'], out) != kept['whole']: raise SystemExit('audit: counts.json is stale')
    print('audit: %d windows, %d data operands, %s' % (len(doc['windows']), len(out), json.dumps(dict(n), sort_keys=True)))
    print(json.dumps(counts(out), indent=1, sort_keys=True))
    controls(nd, good)


def controls(nd, good):
    """Changed contents must not be called equal; a run of one letter must be called never compiled."""
    n = collections.Counter(); seen = set()

    def refuse(name, d, note, va, tail, a, want=None):
        r = again(nd, d, note, va, tail, a)
        if r[0] == N.EQUAL or want and r[0] != want: raise SystemExit('audit: control accepted: %s at %#x: %s' % (name, a, r))
        n[name] += 1

    for d, note, va, tail, a in good:
        if d[0] == 'bytes':
            raw = bytes.fromhex(d[1]); t = lib.printable(raw)
            refuse('flipped byte', ['bytes', bytes([raw[0] ^ 1]).hex() + raw[1:].hex()], note, va, tail, a)
            if t and len(raw) >= 4: refuse('run of one letter', ['bytes', (b'x' * len(raw)).hex()], note, va, tail, a, N.PLACE)
            if t and len(set(raw)) > 3 and nd.read(va + 1, len(raw)) != raw and not note: refuse('address moved by one', d, note, va + 1, tail, a)
        elif d[0] == 'table': refuse('jump table entry moved', ['table', [d[1][0] + 1] + d[1][1:]], note, va, tail, a)
        elif d[0] == 'tail' and d[1]: refuse('Location line changed', ['tail', d[1], d[2] + 1, d[3]], note, va, tail, a, N.PATHLINE)
        elif d[0] == 'obj':
            raw = bytearray.fromhex(d[1]); holes = {o for o, _ in d[2]}
            k = next((i for i in range(0, len(raw) - 7, 8) if i not in holes), None)
            if k is not None:
                bad = bytearray(raw); bad[k] ^= 1
                refuse('word of an object changed (lengths, lines, sizes)', ['obj', bytes(bad).hex(), d[2]], note, va, tail, a)
            for j, (o, s) in enumerate(d[2]):
                if s[0] == 'bytes' and len(s[1]) > 2 and (o + 16 > len(raw) or struct.unpack_from('<Q', raw, o + 8)[0]):
                    s = ['bytes', '%02x' % (int(s[1][:2], 16) ^ 1) + s[1][2:]]
                    refuse('text behind a pointer changed', ['obj', d[1], d[2][:j] + [[o, s]] + d[2][j + 1:]], note, va, tail, a)
    print('controls refused: ' + json.dumps(dict(sorted(n.items())), sort_keys=True))


if __name__ == '__main__':
    if sys.argv[1:] == ['--collect']: collect()
    elif sys.argv[1:] == ['--check']: check()
    else: raise SystemExit(__doc__)
