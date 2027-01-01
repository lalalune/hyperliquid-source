#!/usr/bin/env python3
"""content.py: what every data, call and GOT operand of the 791 assets functions with a window refers to in our compiled objects (compiled.json.gz) and in #115.

content.py            checks operands.tsv.gz and counts.json against the ELF and the compiled records, and runs the controls
content.py --write    writes them
content.py ADDR...    prints the operands of windows
compiled.json.gz comes from the builds in builds/ (builds/pack.py); names.tsv.gz holds the registry's names of the functions the operands reach."""
import collections, gzip, hashlib, json, lzma, re, struct, subprocess, sys
from pathlib import Path
V = Path(__file__).resolve().parent
AUDIT = V.parent / 'RE-001-node115-five-operand-audit'
sys.path[:0] = [str(AUDIT), str(V.parent / 'RE-001-node115-relocation-engine')]
import lib, node as N, engine as E
from lib import mask, spans
EQ, PATH, EXT, BELOW, OPENB, NAME, GEN, DIFF, STUB, LINE, NONE, OPEN, PUB, LTO = 'equal', 'only the build path', 'external symbol of the same name', 'equal body, below it differs', 'equal body, below it open', 'same function by name', 'same generic by name', 'differs', 'own stand-in, another body', 'path or line differs', 'no build has this body', 'open', 'std function, equal to the published rlib', 'std function, its ThinLTO form in another packet'
OK = EQ, PATH, EXT, PUB, LTO
RANK = {EQ: 0, PUB: 0.02, LTO: 0.04, EXT: 0.05, PATH: 0.1, NAME: 1, OPENB: 1.5, GEN: 2, LINE: 2.5, STUB: 3, OPEN: 4, BELOW: 5, DIFF: 6}
FROM = {N.EQUAL: EQ, N.OPEN: OPEN, N.PATHLINE: DIFF, N.PLACE: DIFF, N.DIFFERS: DIFF}


STD = re.compile(r'<(char|str|bool|\[\w+\]|[iuf]\d+|[iu]size)>::\w+$|<?(core|alloc|std)::(?!ptr::drop_in_place|ops::function::FnOnce)[\w:]*(<impl [\w:]+>|<&?\w+ as [\w:]+>)?>?(::[\w]+)*$|<(alloc|std|core)::[\w:]+( as [\w:]+)?>::\w+$')


# Std functions that ThinLTO compiled again with another choice of inlined callees than our builds: the landed packet that links this body from
# its own rustc 1.95.0 objects. Taken only if the symbol name is the same; the body itself is not compared here.
RELINKED = {0x167f130: 'RE-002-node115-std-float-link', 0x1683960: 'RE-002-node115-std-float-link', 0x16848f0: 'RE-002-node115-thinlto-import-link',
            0x4592980: 'RE-002-node115-rust-tls-runtime-census', 0x43bd550: 'RE-002-node115-wave20-alloc-drop-link', 0x231dc90: 'RE-002-node115-alloc-vector-link',
            0x5963650: 'RE-002-node115-alloc-vector-link', 0x141e3a0: 'RE-009-i3910-format35', 0x141ca00: 'RE-002-node115-sysroot-thin-link'}


class Image(N.Node):
    """#115: operands of a function, names of functions."""
    def __init__(self, names=None):
        super().__init__(E.Image()); self.label = names if names is not None else {int(l.split('\t')[0], 16): l.split('\t')[1] for l in gzip.open(V / 'names.tsv.gz', 'rt').read().splitlines()}; self._ops = {}

    def ops(self, a, n):
        """{offset: (class, destination, distance to the instruction's end, mnemonic)}; destination is an address or 'import:x'"""
        if (a, n) not in self._ops:
            out = {}
            for off, (form, end, mn) in E.decode(self.i.read(a, n), a)[0].items():
                if form not in ('rip', 'branch'): continue
                va = a + end + struct.unpack('<i', self.i.read(a + off, 4))[0]
                if form == 'branch':
                    if a <= va < a + n: continue
                    out[off] = 'call', self.i.plt.get(va, va), end - off, mn
                elif va in self.i.got: out[off] = 'got', self.i.got[va], end - off, mn
                elif self.i.section(va) == '.text': out[off] = 'call', va, end - off, mn
                else: out[off] = 'data', va, end - off, mn
            self._ops[a, n] = out
        return self._ops[a, n]

    def named(self, va):
        if isinstance(va, str): return va
        r = self.label.get(va); return r if r else 'fn %#x' % va if self.i.section(va) == '.text' else self.show(va)


def digest(body, kinds):
    """Hash of a body without its relocation fields."""
    return hashlib.sha256(mask(body, [spans(k, o) for o, k in kinds])).hexdigest()[:24]


class Cap:
    """Compiled functions [name, size, body hash, operands, relocation kinds, index of the published body if it is a std function] compared with #115."""
    def __init__(self, fns, img): self.fns, self.img, self.memo, self.fresh, self.same = fns, img, {}, [], {}

    def same_body(self, i, va):
        if (i, va) not in self.same:
            name, size, sha, _, kinds, _ = self.fns[i]
            self.same[i, va] = False if self.img.i.starts.get(va) != size else None if sha is None else digest(self.img.i.read(va, size), kinds) == sha
        return self.same[i, va]

    def fn(self, i, va):
        """(class, note) of compiled function i against #115 va, as far as known; settle() repeats until nothing changes, so that recursive functions
        are equal only if every member of the cycle is."""
        if not isinstance(va, int): return OPEN, 'import against a compiled function'
        if (i, va) not in self.memo: self.memo[i, va] = EQ, ''; self.fresh.append((i, va))
        return self.memo[i, va]

    def settle(self):
        changed = True
        while changed:
            while self.fresh: p = self.fresh.pop(); self.memo[p] = self.below(*p)
            changed = False
            for p in list(self.memo):
                r = self.below(*p); changed |= r != self.memo[p]; self.memo[p] = r
            changed |= bool(self.fresh)      # a std function that is no longer equal brings in the pair of its published body

    def below(self, i, va):
        r, alt = self.below1(i, va), self.fns[i][5]
        if r[0] in OK or alt is None: return r
        p = self.below1(alt, va)      # the published body of the same std function
        return (PUB, '') if p[0] in OK else min(r, p, key=lambda x: RANK[x[0]])

    def below1(self, i, va):
        s = self.same_body(i, va)
        if s is False and va in RELINKED and key(self.fns[i][0]) == key(self.img.label.get(va, '')): return LTO, RELINKED[va]
        if s is None: return OPENB, 'body too large, sizes equal'
        if not s: return DIFF, 'body %d B, #115 %s B' % (self.fns[i][1], self.img.i.starts.get(va))
        std = bool(STD.match(key(self.fns[i][0]) or '')); res = self.operands(i, va, std)
        if res is None: return (EQ, '') if std else (OPENB, 'depth limit')
        worst = max(res.values(), key=lambda x: RANK[x[0]], default=(EQ, ''))
        if worst[0] in OK: return (PATH, 'below') if worst[0] == PATH else (EQ, '')
        if worst[0] == NAME: return NAME, 'below: ' + worst[1].removeprefix('below: ')
        return BELOW if worst[0] in (DIFF, BELOW, STUB, LINE) else OPENB, '; '.join('+%d %s: %s' % (o, x[0], x[1]) for o, x in sorted(res.items()) if x[0] not in OK)[:300]

    def operands(self, i, va, shallow=False):
        """{offset: (class, note, compiled descriptor)} of the function at va compiled as fn i"""
        name, size, body, fields, kinds, _ = self.fns[i]
        if fields is None: return None
        have = {o: (k, d) for o, k, d in fields}; out = {}; tls = [spans(k, o) for o, k in kinds if k in lib.TLS]
        for off, (cls, to, tail, mn) in self.img.ops(va, size).items():
            if off not in have:
                if any(lo <= off < hi for lo, hi in tls): continue
                out[off] = (OPEN, 'no relocation in the build', None); continue
            d = have[off][1]
            if shallow and isinstance(to, int) and (f := d if d[0] == 'fn' else d[2] if d[0] == 'got' and d[2][0] == 'fn' else None):      # inside std: bodies, not what they call
                s = self.same_body(f[1], to) or self.fns[f[1]][5] is not None and self.same_body(self.fns[f[1]][5], to) or self.below1(f[1], to)[0] == LTO; out[off] = (EQ, '', d) if s else (*self.name2(f[1], to), d)
                if s is None: out[off] = EQ, '', d
                continue
            out[off] = self.one(d, cls, to, va) + (d,)
        return out

    def one(self, d, cls, to, start):
        k = d[0]
        if k == 'got':      # through the GOT in both, or relaxed to a direct reference
            if d[2][0] == 'ext': return self.name(d[1], to)
            return self.one(d[2], cls, to, start)
        if k == 'tls': return OPEN, 'thread local'
        if k == 'ext': return self.name(d[1], to)
        if k == 'fn': return self.name2(d[1], to)
        if not isinstance(to, int): return DIFF, 'import'
        return self.data(d, to, start)

    def name2(self, i, to):
        r = self.fn(i, to)
        if r[0] == DIFF and 'FnOnce::call_once' in (key(self.fns[i][0]) or ''): return STUB, r[1]      # the initializer of a static, ours
        if r[0] == DIFF and (n := self.name(self.fns[i][0], to)[0]) in (NAME, GEN, EXT): return GEN if n == GEN else NAME, r[1]
        if r[0] == DIFF and own(key(self.fns[i][0]) or self.fns[i][0]): return STUB, r[1]
        return r

    def name(self, name, to):
        if isinstance(to, str): return (EQ, 'import') if to == 'import:' + name else (DIFF, 'import')
        r = self.img.label.get(to)
        if r and re.search(r'(?<![\w.])(_rjem_)?%s$' % re.escape(name), r): return EXT, 'external in the build'
        if r and key(name) and key(name) == key(r): return GEN if re.search(r'(?<![\w:])[A-Z]\d?(?=[>,;)\]]| as )', key(name)) else NAME, 'external in the build'
        if r and key(name) and key(r) and '::' in key(name) and bare(key(name)) == bare(key(r)): return GEN, 'external in the build'
        return OPEN, 'external in the build'

    def data(self, d, va, start):
        """like Node.judge, with functions behind pointers compared as functions"""
        nd = self.img
        if d[0] != 'obj':
            c, n = nd.judge(d, va, start); return FROM[c], n if c != N.PATHLINE else 'path or line: ' + n
        want = lib.location(d)
        if want:
            have = nd.loc(va)
            if have == want: return EQ, ''
            if have and have[1:] == want[1:] and tailpath(have[0]) == tailpath(want[0]): return PATH, 'Location; another path in front'
            return (LINE, 'Location %s:%d:%d' % have) if have else (DIFF, 'not a Location')
        flat, fns = [d[0], d[1], []], []
        res = []
        for o, sub in d[2]:
            to = nd.i.relative(va + o)
            if to is None: res.append((DIFF, 'no pointer at +%d' % o)); continue
            if sub[0] == 'fn': c, n = self.name2(sub[1], to); res.append((c, '+%d: %s' % (o, n)))
            elif sub[0] == 'ext': c, n = self.name(sub[1], to); res.append((c, '+%d: %s' % (o, n)))
            else:
                raw = bytes.fromhex(d[1])
                if sub[0] == 'bytes' and o + 16 <= len(raw) and all(p != o + 8 for p, _ in d[2]):
                    n = struct.unpack_from('<Q', raw, o + 8)[0]
                    if 0 < 2 * n < len(sub[1]): sub = ['bytes', sub[1][:2 * n]]
                c, n = self.data(sub, to, start); res.append((c, '+%d: %s' % (o, n)))
        raw, have, holes = bytes.fromhex(d[1]), nd.read(va, len(d[1]) // 2), {o for o, _ in d[2]}
        for i in range(0, len(raw) & ~7, 8):
            if i not in holes and (have is None or nd.i.relative(va + i) is not None or have[i:i + 8] != raw[i:i + 8]): res.append((DIFF, 'word at +%d' % i))
        if len(raw) % 8 and (have is None or have[len(raw) & ~7:] != raw[len(raw) & ~7:]): res.append((DIFF, 'tail'))
        bad = [r for r in res if r[0] != EQ]
        return max(res, key=lambda r: RANK[r[0]])[0], '; '.join(n for _, n in bad)[:300]


def tailpath(p): p = '/' + re.sub(r'-\d+\.\d+[^/]*', '', p); return p[p.rindex('/src/', 0, p.rindex('/') + 1) :] if '/src/' in p else p.split('/')[-1]


LIBS = set('''core alloc std serde serde_core serde_json rmp rmp_serde indexmap hashbrown chrono impl_serde primitive_types fixed_hash byteorder itoa ryu zmij smallvec equivalent
    allocator_api2 tikv_jemallocator tikv_jemalloc_sys memchr foldhash bytes hex num_traits uint anyhow compiler_builtins tiny_keccak impl_codec rustc_hash'''.split())


def own(name):
    """Does the name hold a crate that is neither the standard library nor a published crate?"""
    return bool(set(re.findall(r'(?<![\w:])([a-z_]\w*)(?=::)', name)) - LIBS) or '::' not in name


def key(label):
    """Path of a function without hashes, crate disambiguators and type arguments; keys.tsv.gz holds the demangled form of every symbol used."""
    return KEYS[label]


KEYS = {}


def close(s, i):
    n = 0
    for j in range(i, len(s)):
        n += (s[j] == '<') - (s[j] == '>' and s[j - 1] != '-')
        if n == 0: return j
    return len(s) - 1


def bare(s):
    """The path without type arguments: `<X as Y>::m` stays a pair, `<X>::m` becomes X::m."""
    s = s.strip(); s = re.sub(r"^(&(mut )?)+", '', s); s = re.sub(r'_::<impl ([^<>]|<[^<>]*>)*>::', '_::', s) if False else s
    if s.startswith('<'):
        j = close(s, 0); inner, rest = s[1:j], s[j + 1:]; n = 0
        for k in range(len(inner)):
            n += (inner[k] == '<') - (inner[k] == '>' and inner[k - 1] != '-')
            if n == 0 and inner.startswith(' as ', k): return '<%s as %s>' % (bare(inner[:k]), bare(inner[k + 4:])) + bare2(rest)
        return bare(inner) + bare2(rest)
    return bare2(s)


def bare2(s):
    out, i = '', 0
    while i < len(s):
        if s[i] == '<' and not s.startswith('<impl ', i): i = close(s, i) + 1; out = out[:-2] if out.endswith('::') else out; continue
        out += s[i]; i += 1
    return out


def show(c, d):
    if d is None: return '-'
    if d[0] == 'got': return 'GOT ' + show(c, d[2])
    if d[0] == 'fn': return 'fn ' + (key(c.fns[d[1]][0]) or c.fns[d[1]][0])[:160]
    if d[0] == 'obj' and not lib.location(d):
        raw = bytes.fromhex(d[1]); return 'object %d B: %s' % (len(raw), '; '.join('+%d->%s' % (o, show(c, x)) for o, x in d[2]))[:300]
    return lib.show(d)[:300]


def load():
    d = json.loads(gzip.open(V / 'compiled.json.gz').read())
    KEYS.update({k: v or None for k, v in (l.split('\t') for l in gzip.open(V / 'keys.tsv.gz', 'rt').read().splitlines())})
    return d


def judge(d, img):
    """{window: {offset: [operand kind, target, [(class, note, compiled operand)] per build]}}"""
    cap = Cap(d['fns'], img); wins = [(int(a, 16), w) for a, w in d['windows'].items()]
    for a, w in wins:
        for _, _, i in w['builds']: cap.operands(i, a)
    cap.settle(); out = {}
    for a, w in wins:
        res = [cap.operands(i, a) for _, _, i in w['builds']]
        out[a] = {off: [cls, to, [r.get(off, (OPEN, 'no relocation in the build', None)) for r in res]] for off, (cls, to, tail, mn) in sorted(img.ops(a, w['size']).items())}
    return cap, out


COLUMNS = 'window offset operand #115_address class build ours #115 note'.split()


def rows(d, cap, out, img):
    """one line per operand: the first build of the window, or, if that one is not equal, the first other build that is"""
    for a, w in sorted((int(a, 16), w) for a, w in d['windows'].items()):
        for off, (cls, to, res) in out[a].items():
            n = next((n for n, r in enumerate(res) if r[0] in OK), 0)
            c, note, ours = res[n] if res else (w.get('state') or NONE, '', None)
            yield [hex(a), str(off), cls, to if isinstance(to, str) else hex(to), c, w['builds'][n][0] if res else '-', show(cap, ours), img.named(to), note]


def clean(x): return re.sub(r'[\t\n\r]', ' ', str(x))[:260]


def counts(d, lines):
    f = collections.defaultdict(collections.Counter); w = collections.defaultdict(set); every = collections.defaultdict(set)
    for l in lines: f[l[2]][l[4]] += 1; w[l[0]].add(l[4]); every[l[0]].add(l[5])
    good = [a for a, c in w.items() if c <= set(OK)]
    # data operands that the operand audit of five components left without a compiled content
    audit = [l.split('\t') for l in lzma.open(AUDIT / 'findings.tsv.xz', 'rt').read().splitlines()[1:]]; mine = {(l[0], l[1]): l[4] for l in lines}
    was = {(a, o.lstrip('+')): c for a, o, _, _, c, *_ in audit if a in d['windows']}; now = collections.defaultdict(collections.Counter)
    for k, c in was.items(): now[c][mine.get(k, 'not an operand here')] += 1
    late = {(a, str(o)) for a, x in d['windows'].items() for o in x['filled']}
    return {'target_sha256': d['target'], 'registry_commit': d['registry'], 'windows': len(d['windows']), 'operands': len(lines), 'by_operand_kind': {k: dict(sorted(v.items())) for k, v in sorted(f.items())},
            'operands_whose_registered_value_was_put_in_later': dict(sorted(collections.Counter(l[4] for l in lines if (l[0], l[1]) in late).items())),
            'windows_with_a_build': sum(bool(x['builds']) for x in d['windows'].values()), 'windows_all_equal': len(good), 'windows_all_equal_in_one_build': sum(len(every[a]) == 1 for a in good),
            'windows_without_operands': sorted(a for a in d['windows'] if a not in w),
            'data_fields_by_class_in_the_operand_audit': {k: dict(sorted(v.items())) for k, v in sorted(now.items())}, 'windows_not_in_the_operand_audit': len(set(d['windows']) - {a for a, _ in was}),
            'windows_by_class': dict(sorted(collections.Counter(c for v in w.values() for c in v).items()))}


def controls(d, img):
    """Changed records must not stay equal: one byte of a compiled text or constant, the line of a Location, one byte of a function body, an operand's address."""
    cap, out = judge(d, img); seen = collections.Counter(); kept = collections.Counter()
    def bad(name, r): seen[name] += 1; kept[name] += r[0] in OK
    for a, w in d['windows'].items():
        for _, _, i in w['builds'][:1]:
            for off, (cls, to, res) in out[int(a, 16)].items():
                c, _, ours = res[0]
                if c not in OK or ours is None or not isinstance(to, int): continue
                if ours[0] == 'bytes':
                    raw = bytearray.fromhex(ours[1]); raw[0] ^= 1; bad('byte of a text or constant', cap.data(['bytes', raw.hex()], to, int(a, 16)))
                    bad('address moved by one', cap.data(ours, to + 1, int(a, 16))) if len(set(raw)) > 2 else None
                elif loc := lib.location(ours):
                    raw = bytearray.fromhex(ours[1]); raw[16] ^= 1; bad('line of a Location', cap.data([ours[0], raw.hex(), ours[2]], to, int(a, 16)))
                elif ours[0] == 'table': bad('jump table entry', cap.data(['table', [ours[1][0] + 1] + ours[1][1:]], to, int(a, 16)))
                elif ours[0] == 'obj' and ours[2] and ours[2][0][1][0] == 'bytes' and len(ours[2][0][1][1]) > 2:
                    o, sub = ours[2][0]; raw = bytearray.fromhex(sub[1]); raw[0] ^= 1; bad('text behind a pointer', cap.data([ours[0], ours[1], [[o, ['bytes', raw.hex()]]] + ours[2][1:]], to, int(a, 16)))
                elif ours[0] == 'fn' and cap.fns[ours[1]][2]:
                    f = cap.fns[ours[1]]; body = bytearray(img.i.read(to, f[1])); hole = {x for o, k in f[4] for x in range(*spans(k, o))}
                    at = next(x for x in range(len(body)) if x not in hole); body[at] ^= 1; seen['byte of a callee'] += 1; kept['byte of a callee'] += digest(bytes(body), f[4]) == f[2]
    return {k: {'tried': n, 'still equal': kept[k]} for k, n in sorted(seen.items())}


def main():
    d = load(); img = Image(); cap, out = judge(d, img); lines = [[clean(x) for x in l] for l in rows(d, cap, out, img)]
    if sys.argv[1:] and sys.argv[1].startswith('0x'):
        for l in lines:
            if l[0] in sys.argv: print(*l, sep=' | ')
        return
    table = '\t'.join(COLUMNS) + '\n' + ''.join('\t'.join(l) + '\n' for l in lines); c = counts(d, lines); c['controls'] = controls(d, img); text = json.dumps(c, indent=1, ensure_ascii=False, sort_keys=True) + '\n'
    if '--write' in sys.argv:
        (V / 'operands.tsv.gz').write_bytes(gzip.compress(table.encode(), 9, mtime=0)); (V / 'counts.json').write_text(text)
    same = gzip.open(V / 'operands.tsv.gz').read() == table.encode() and (V / 'counts.json').read_text() == text
    print(text, end=''); print('operands.tsv.gz and counts.json', 'recompute' if same else 'DIFFER')
    sys.exit(not same or any(x['still equal'] for x in c['controls'].values()))


if __name__ == '__main__': main()
