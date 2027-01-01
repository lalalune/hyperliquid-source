#!/usr/bin/env python3
"""pack.py CAPS SLIM ROWS: chooses for every window the build with the most equal operands, then builds that add equal ones, and writes
compiled.json.gz, names.tsv.gz and keys.tsv.gz of the packet. CAPS holds one capture per build (cap.py); SLIM the registry's names."""
import gzip, hashlib, json, os, re, subprocess, sys
from pathlib import Path
K = Path(os.environ.get('PACKET', Path(__file__).resolve().parents[1])); sys.path.insert(0, str(K))
import content as C
from content import lib
MORE = 3
FILT = next(p for p in ('/opt/homebrew/opt/binutils/bin/c++filt', '/usr/bin/c++filt') if Path(p).exists())


class Keys(dict):
    def fill(self, labels):
        sym = {l: m[0] for l in labels if l not in self and (m := re.search(r'(_ZN[\w.$]+E|_R[A-Za-z]\w+)', l))}
        todo = sorted(set(sym.values())); got = dict(zip(todo, subprocess.run([FILT], input='\n'.join(todo), capture_output=True, text=True).stdout.split('\n')))
        for l in labels:
            if l in self: continue
            s = got[sym[l]] if l in sym else re.sub(r' \[[^\]]*\]$', '', re.sub(r'^(rustc|[\w-]+) \(?(rustc-)?\d+\.\d+\.\d+[^ :]*\)?:? ', '', l))
            s = re.sub(r'\.llvm\.\d+$', '', re.sub(r'\[[0-9a-f]+\]', '', re.sub(r'::h[0-9a-f]{16}', '', s)))
            self[l] = s if '::' in s or l in sym else l if re.fullmatch(r'\w+', l) else None

    def __missing__(self, l): self.fill([l]); return self[l]


def links(d):
    if not isinstance(d, list) or not d: return
    if d[0] == 'fn': yield d
    elif d[0] == 'got': yield from links(d[2])
    elif d[0] == 'obj':
        for _, x in d[2]: yield from links(x)


def imports(d):
    """names of functions that a build only imports"""
    if not isinstance(d, list) or not d: return
    if d[0] == 'ext': yield d[1]
    elif d[0] == 'got': yield d[1]; yield from imports(d[2])
    elif d[0] == 'obj':
        for _, x in d[2]: yield from imports(x)


def main(caps, slim, rows):
    names = {r[0]: r[4] for r in json.loads(gzip.open(slim).read())}; R = json.loads(gzip.open(rows).read()); C.KEYS = Keys(); C.KEYS.fill(names.values())
    img = C.Image(names); found = {r['start']: [] for r in R['rows']}
    for p in sorted(Path(caps).glob('*.json.gz')):
        d = json.loads(gzip.open(p).read()); C.KEYS.fill([f[0] for f in d['fns']])
        fns = [[f[0], f[1], None if len(f[2]) == 64 and f[1] > 32 else C.digest(bytes.fromhex(f[2]), f[4]), f[3], f[4], f[5]] for f in d['fns']]
        cap = C.Cap(fns, img); wins = [(int(a), h) for a, h in d['hits'].items() if int(a) in found]
        for a, h in wins:
            for _, i in h: cap.operands(i, a)
        cap.settle()
        for a, h in wins:
            for sym, i in h:
                res = cap.operands(i, a) or {}; found[a].append((sum(C.RANK[x[0]] ** 2 for x in res.values()), d['tag'], sym, cap, i, {o for o, x in res.items() if x[0] in C.OK}))
    out, index, windows = [], {}, {}

    def keep(cap, i):
        if (id(cap), i) in index: return index[id(cap), i]
        n = index[id(cap), i] = len(out); name, size, sha, fields, kinds, alt = cap.fns[i]; out.append(None)
        if fields is not None and not any(v for (j, _), v in cap.same.items() if j == i) and i not in cap.roots: fields = None      # never compared below this function
        def copy(d):
            if d[0] == 'fn': return ['fn', keep(cap, d[1])]
            if d[0] == 'got': return ['got', d[1], copy(d[2])]
            if d[0] == 'obj': return lib.clean([d[0], d[1], [[o, copy(x)] for o, x in d[2]]])
            return d
        out[n] = [name, size, sha, fields and [[o, k, copy(d)] for o, k, d in fields], kinds, None if alt is None else keep(cap, alt)]; return n
    sys.setrecursionlimit(100000)
    for r in R['rows']:
        a = r['start']; c = sorted(found[a], key=lambda x: x[:3]); take = c[:1]; have = set(c[0][5]) if c else set()
        while c and len(take) <= MORE:
            best = max(c, key=lambda x: len(x[5] - have))
            if not best[5] - have: break
            take.append(best); have |= best[5]
        for x in take: x[3].roots = getattr(x[3], 'roots', set()) | {x[4]}
        # relocation fields of the row's earlier bodies: their value in the registered body was put in later
        late = sorted({x if isinstance(x, int) else x[0] if isinstance(x, list) else x['offset'] for c in r['chain'] for x in c.get('rel') or []})
        windows[hex(a)] = {'size': r['end'] - a, 'record': r['row']['id'], 'filled': late, 'builds': [[x[1], x[2], x] for x in take]}
    for w in windows.values(): w['builds'] = [[t, s, keep(x[3], x[4])] for t, s, x in w['builds']]
    d = {'target': hashlib.sha256((lib.ROOT / 'artifacts/node/115/hl-node').read_bytes()).hexdigest(), 'registry': R['rev'], 'windows': windows, 'fns': out}
    d = json.loads(json.dumps(d, sort_keys=True))
    # names: every #115 function that the comparison asks for
    class Used(dict):
        def get(self, a, default=None):
            if a in names: self[a] = names[a]
            return names.get(a, default)
    used = Used(); img2 = C.Image(used); used2 = C.KEYS; cap, o = C.judge(d, img2); list(C.rows(d, cap, o, img2)); img2.label = used
    clean = lambda s: re.sub(r'[\t\n]', ' ', s)
    lab = {a: clean(n) for a, n in sorted(used.items())}; C.KEYS.fill(lab.values())
    zipped = lambda t: gzip.compress(t.encode(), 9, mtime=0)
    (K / 'names.tsv.gz').write_bytes(zipped(''.join('%#x\t%s\n' % x for x in lab.items())))
    (K / 'keys.tsv.gz').write_bytes(zipped(''.join('%s\t%s\n' % (l, C.KEYS[l] or '') for l in sorted(set(lab.values()) | {f[0] for f in out} | {n for f in out for _, _, x in f[3] or [] for n in imports(x)}))))
    (K / 'compiled.json.gz').write_bytes(zipped(json.dumps(d, separators=(',', ':'), sort_keys=True)))
    print(len(windows), 'windows,', sum(bool(w['builds']) for w in windows.values()), 'with a build,', len(out), 'functions,', len(lab), 'names')


if __name__ == '__main__': main(*sys.argv[1:])
