#!/usr/bin/env python3
"""cap.py TAG DIR...: pair the functions of one build with the 793 windows (whole body equal outside relocation fields) and keep, for every pair,
the compiled function with everything it refers to: bodies of callees, texts, tables, vtables, down to DEPTH calls. #115 is only used for the pairing."""
import gzip, json, os, sys
from collections import defaultdict, deque
from pathlib import Path
V = Path(__file__).resolve().parent; D = Path(os.environ.get('DATA', 'work/assets-content')); sys.path[:0] = [str(V.parents[1] / 'RE-001-node115-five-operand-audit'), str(V.parents[1] / 'RE-001-node115-relocation-engine')]
import lib
from lib import objects, spans, mask
import capstone
from capstone import x86
DEPTH, BIG = 8, 40000
STD = sorted(Path(os.path.expanduser('~/.rustup/toolchains/1.95.0-aarch64-apple-darwin/lib/rustlib/x86_64-unknown-linux-gnu/lib')).glob('*.rlib'))
STD = [p for p in STD if p.name.split('-')[0] in ('libstd', 'libcore', 'liballoc', 'libcompiler_builtins', 'libhashbrown')]
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64); md.detail = True


def windows():
    f = D / 'windows.json.gz'
    if not f.exists():
        import engine as E
        img = E.Image(); f.write_bytes(gzip.compress(json.dumps([[r['start'], img.read(r['start'], r['end'] - r['start']).hex()] for r in json.loads(gzip.open(D / 'rows.json.gz').read())['rows']], sort_keys=True).encode()))
    by = defaultdict(list)
    for a, h in json.loads(gzip.decompress(f.read_bytes())): by[len(h) // 2].append((a, bytes.fromhex(h)))
    return by


def load(paths):
    seen = set()
    for p in map(Path, paths):
        for f in [p] if p.is_file() else sorted(p.rglob('*')):
            if not f.is_file() or 'no-opt' in f.name: continue
            if f.name.endswith('.gz'): got = [(f.name, gzip.decompress(f.read_bytes()))]
            elif f.suffix in ('.o', '.a', '.rlib') or f.suffix == '' and f.read_bytes()[:4] == b'\x7fELF': got = objects.archive(f)
            else: continue
            for name, d in got:
                if d[:6] == b'\x7fELF\x02\x01' and d[16:20] == b'\x01\x00\x3e\x00' and (h := hash(d)) not in seen: seen.add(h); yield objects.Object(name, d)


def tails(body):
    out = {}
    for i in md.disasm(body, 0):
        if i.disp_offset and any(p.type == x86.X86_OP_MEM and p.mem.base == x86.X86_REG_RIP for p in i.operands): out[i.address + i.disp_offset] = i.size - i.disp_offset
    return out


class Graph(lib.Compiled):
    def __init__(self, objs, std):
        super().__init__(objs)
        for o in std:
            for name, i in o.globals.items(): self.globals.setdefault(name, (o, i))
        self.fns, self.index, self.todo, self.level = [], {}, deque(), 0

    def function(self, o, s):
        k = id(o), s[3], s[4]
        if k not in self.index:
            self.index[k] = len(self.fns); self.fns.append([s[0], s[5], None, None]); self.todo.append((len(self.fns) - 1, o, s, self.level + 1))
        return ['fn', self.index[k]]

    def operands(self, o, f, t):
        out = []
        for off, k, q, add in o.rela(f[3]):
            at = off - f[4]
            if not 0 <= at < f[5]: continue
            if k in lib.TLS: out.append([at, k, ['tls', o.syms[q][0]]])
            elif k in lib.GOT: out.append([at, k, ['got', o.syms[q][0], self.referent(o, q, 0)]])
            else: out.append([at, k, self.referent(o, q, add + (4 if k == lib.PLT32 else t.get(at, 4)), (o, f))])
        return out

    def drain(self):
        while self.todo:
            i, o, s, self.level = self.todo.popleft()
            b = o.body(s[3])[s[4]:s[4] + s[5]]; kinds = [[off - s[4], k] for off, k, _, _ in o.rela(s[3]) if s[4] <= off < s[4] + s[5]]
            self.fns[i][2] = b.hex() if len(b) <= BIG else lib.hashlib.sha256(b).hexdigest()
            self.fns[i].append(kinds)
            if self.level <= DEPTH and len(b) <= BIG:
                t = tails(b); self.fns[i][3] = self.operands(o, s, t)
        self.level = 0


def run(tag, paths):
    by = windows(); objs = list(load(paths)); std = [objects.Object(n, d) for p in STD for n, d in objects.archive(p) if d[:4] == b'\x7fELF']
    c = Graph(objs, std); hits = defaultdict(list)
    for o in objs:
        for _, f in o.funcs:
            if f[5] not in by: continue
            body = o.body(f[3])[f[4]:f[4] + f[5]]; holes = [spans(k, off - f[4]) for off, k, _, _ in o.rela(f[3]) if f[4] <= off < f[4] + f[5]]; m = mask(body, holes)
            for a, b in by[f[5]]:
                if mask(b, holes) == m:
                    c.level = 0; hits[a].append([f[0], c.function(o, f)[1]])
    c.drain(); out = Path(os.environ.get('CAPS', D / 'caps')); out.mkdir(exist_ok=True)
    (out / f'{tag}.json.gz').write_bytes(gzip.compress(json.dumps({'tag': tag, 'objects': len(objs), 'hits': {str(a): v for a, v in sorted(hits.items())}, 'fns': c.fns}, sort_keys=True).encode(), 6))
    print(f'cap {tag}: {len(objs)} objects, {len(hits)} windows of 793, {len(c.fns)} functions kept', flush=True)


if __name__ == '__main__': run(sys.argv[1], sys.argv[2:])
