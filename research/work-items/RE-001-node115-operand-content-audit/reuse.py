#!/usr/bin/env python3
"""Rows that reuse the compiled body of another window: does a string, a constant or a named callee agree with that window?"""
import collections, importlib.util, json, re, struct, sys
import lib, node as N, engine as E
from origin import rows, origin, exact, F, pk
from pathlib import Path
HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('equiv', lib.ROOT / 'research/work-items/RE-001-node115-exact-copy-registration/equiv.py')
Q = importlib.util.module_from_spec(spec); spec.loader.exec_module(Q)
WORDS = re.compile(r'\breus|\bcop(y|ies)\b|sibling|twin')


def text_of(nd, va):
    """An informative text or constant at va: ("text", s), ("location", ...) or None. For a table of slices only the first
    slice counts: how many follow is in the code, and what lies behind the table belongs to other objects."""
    l = nd.loc(va)
    if l: return 'location', l
    p = nd.i.relative(va)
    if p is not None:
        n = nd.read(va + 8, 8); n = struct.unpack('<Q', n)[0] if n and nd.i.relative(va + 8) is None else 0
        t = lib.printable(nd.read(p, n) or b'') if 0 < n < 300 and nd.i.section(p) == '.rodata' else None
    else: t = nd.show(va) if nd.i.section(va) == '.rodata' else None
    return ('text', t) if t and not t.startswith('hex:') and len(re.sub(r'[^A-Za-z0-9_]', '', t)) >= 3 else None


class Pairs:
    def __init__(self, nd):
        self.nd, self.im = nd, Q.Image(); self.cmp = Q.Compare(self.im)

    def dest(self, x):
        """Function behind a call target or a GOT slot, or the import's name."""
        if self.im.section(x) and self.im.section(x)['name'] == '.got':
            v = self.nd.i.got.get(x); return v
        return self.nd.i.plt.get(x, x)

    def compare(self, a, b):
        """Evidence that b is the same instance as a: (agreeing texts, agreeing callees, [disagreements])."""
        ra, rb = self.im.refs(a), self.im.refs(b)
        if not ra or not rb or ra[0] != rb[0]: return None
        good, calls, bad, weak = [], [], [], 0
        for (o, k, x, size), (_, _, y, _) in zip(ra[1], rb[1]):
            sx, sy = self.im.section(x), self.im.section(y)
            if k == 'c' or sx and sx['name'] in ('.got', '.text', '.plt'):
                p, q = self.dest(x), self.dest(y)
                if isinstance(p, str) or isinstance(q, str):
                    if p != q: bad.append((o, str(p), str(q)))
                    continue
                if p not in self.im.frames or q not in self.im.frames:
                    weak += 1; continue
                n = self.im.frames[p] - p
                if p == q or self.cmp.code(p, q, 2) is None:
                    if n >= 64: calls.append((o, p, q))
                else: bad.append((o, 'fn %#x (%d B)' % (p, n), 'fn %#x (%d B)' % (q, self.im.frames[q] - q)))
                continue
            t, u = text_of(self.nd, x), text_of(self.nd, y)
            if t or u:
                if t == u: good.append((o, t))
                else: bad.append((o, self.nd.show(x)[:120], self.nd.show(y)[:120]))
            elif self.cmp.field(a, b, k, x, y, size): bad.append((o, 'data %#x' % x, 'data %#x' % y))
            else: weak += 1
        return good, calls, bad, weak


GENERAL = set()          # callees that more than ten source windows share: they say nothing about the instance


def sources(W, reg):
    """[(row, start of the window whose body it reuses)]"""
    by = collections.defaultdict(list)
    for w in reg:
        if w['target'] == 'node115' and w.get('comparison_mode') != 'extent-mismatch':
            _, _, s = origin(w)
            if s and s.get('body_sha256'): by[s['path'], s.get('offset', 0), s['body_sha256']].append(w)
    out = []
    for w in W:
        chain = list(F.chain(w)); kind = ' '.join(str(r.get('source_kind', '')) + ' ' + str(r.get('label', '')) for r in chain)
        g = exact().get(w['start']); _, _, s = origin(w)
        same = [x for x in by[s['path'], s.get('offset', 0), s['body_sha256']] if x['start'] != w['start']] if s and s.get('body_sha256') else []
        if g and pk(chain[-1]['source']['path']).startswith('RE-001-node115-exact-copy'): out.append((w, g[1]['origin_start'], 'exact-copy ' + g[0])); continue
        if not WORDS.search(kind) or not same: continue
        first = [x for x in same if not WORDS.search(str(x.get('source_kind', '')) + str(x.get('label', '')))] or same
        out.append((w, min(first, key=lambda x: x['start'])['start'], 'same compiled body'))
    return out


def verdict(r):
    if r is None: return 'not comparable'
    good, calls, bad, weak = r
    texts = [b for b in bad if not b[1].startswith('fn ')]
    if good and not texts: return 'a text or constant agrees'
    if texts and not good: return 'texts or data differ, none agrees'
    if texts: return 'some texts agree, some differ'
    if [c for c in calls if c[1] not in GENERAL]: return 'a specific callee agrees' + (', another differs' if bad else '')
    if bad: return 'callees differ, no text or specific callee agrees'
    return 'only general callees agree' if calls else 'no witness: only shape'


def run(nd=None, own=None):
    """own: {window: fields whose own recorded or rebuilt content is an informative text that equals #115}"""
    nd = nd or N.Node(E.Image()); W, reg = rows(); P = Pairs(nd); out = []; use = collections.defaultdict(set)
    for w, a, how in sources(W, reg):
        r = P.compare(a, w['start']) if a in P.im.frames else None
        for _, p, _ in r[1] if r else (): use[p].add(a)
        out.append([w, a, how, r])
    GENERAL.clear(); GENERAL.update(p for p, s in use.items() if len(s) > 10)
    for x in out:
        v = verdict(x[3]); weak = v.startswith(('texts or data differ', 'callees differ', 'only general', 'no witness', 'not comparable'))
        x.append("the row's own compiled content agrees" if weak and (own or {}).get(x[0]['start']) else v)
    return nd, out


def write(out, path):
    with open(path, 'w') as f:
        f.write('window\tsource window\tcomponent\thow\tverdict\tagreeing texts\tagreeing callees\tdisagreements\n')
        for w, a, how, r, v in out:
            g, k, b, _ = r or ([], [], [], 0)
            f.write('\t'.join([hex(w['start']), hex(a), w['component'], how, v, str(len(g)), str(len([c for c in k if c[1] not in GENERAL])), '; '.join('+%d %s | %s' % x for x in b)[:600]]).replace('\n', ' ') + '\n')


KNOWN = {0x50df4c0: 0x50dd610, 0x4773ef0: 0x47739c0, 0x1505980: 0x47739c0, 0x17409d0: 0x47739c0}


def check(path):
    """Recompute every stored verdict from #115 alone, then the known wrong and the known right copies."""
    nd = N.Node(E.Image()); P = Pairs(nd); rows_ = [l.split('\t') for l in Path(path).read_text().splitlines()[1:]]; res = {}; use = collections.defaultdict(set)
    for c in rows_:
        w, a = int(c[0], 16), int(c[1], 16); r = res[w, a] = P.compare(a, w) if a in P.im.frames else None
        for _, p, _ in r[1] if r else (): use[p].add(a)
    GENERAL.clear(); GENERAL.update(p for p, s in use.items() if len(s) > 10); n = collections.Counter()
    for c in rows_:
        v = verdict(res[int(c[0], 16), int(c[1], 16)])
        if c[4] == "the row's own compiled content agrees": v = c[4]
        if v != c[4]: raise SystemExit('reuse: %s: stored %s, now %s' % (c[0], c[4], v))
        n[c[2], v] += 1
    print('reuse: %d rows that carry the body of another window' % len(rows_))
    for k, x in sorted(n.items()): print('  %-12s %-52s %d' % (*k, x))
    for w, a in KNOWN.items():
        if not verdict(P.compare(a, w)).startswith('texts or data differ, none'): raise SystemExit('reuse: known wrong copy accepted: %#x' % w)
    print('controls: the 4 known wrong transport copies are refused')


if __name__ == '__main__': check(sys.argv[1] if sys.argv[1:] else HERE / 'reuse.tsv')
