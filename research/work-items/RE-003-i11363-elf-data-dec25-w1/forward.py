"""Predict R_X86_64_RELATIVE records from compiled objects and the code operands of #115. Never reads .rela.dyn.

  forward.py OBJECTS OUT INDEX...   OBJECTS/INDEX/ holds the objects of that line of harnesses.tsv of
                                    RE-003-node115-elf-data-core-dec24-w1 (its rebuild.py makes them); JOBS sets the processes

A compiled function may stand at every node FDE of its size that is equal outside relocation fields. Two checks follow: the
data that its operands reach must have the compiled bytes (content), and its direct calls must reach a possible address of the
callee. A place counts as known only by the first two rules of these:

  fn-only      one node function has the code
  fn-content   one is left when the data that the operands reach decides
  fn-operand   direct operands of functions known by those rules all give this one address
  fn-near      every method of a table of the same object has a copy within 4 KiB of the function that loads the table, any other
               copy is at least 16 times as far away, and only one possible address of that function meets this
  ro1          the complete constant occurs once in .rodata

Tables and .got slots are placed by operands of functions with one possible address (fn-only), or of the function in fn-near.
"""
import collections, json, os, struct, sys, time
from pathlib import Path
ROOT = Path(__file__).resolve()
while not (ROOT / 'tools' / 'unwind_compare_115.py').exists(): ROOT = ROOT.parent
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as unwind
CAP, ROUNDS, MIN = 400, 6, 8

def blank(body, fields):
    out = bytearray(body)
    for at, width in fields: out[at:at + width] = bytes(width)
    return bytes(out)

class Node:
    def __init__(self):
        self.image = im = unwind.load_target()
        self.secs, self.data, self.fdes = im.secs, im.data, im.fdes
        self.by_size = collections.defaultdict(list)
        for start, f in self.fdes.items(): self.by_size[f['end'] - start].append(start)
        plt = self.secs['.plt']; self.plt = plt['address'], plt['address'] + plt['size']
        got = self.secs['.got']; self.got = got['address'], got['address'] + got['size']
        ro = self.secs['.rodata']; self.ro = self.data[ro['offset']:ro['offset'] + ro['size']]; self.copies = {}
        self.code = {}
    def body(self, a):
        if a not in self.code: self.code[a] = self.image.body(a, self.fdes[a]['end'] - a)
        return self.code[a]
    def read(self, address, size):
        for name in ('.rodata', '.data.rel.ro'):
            s = self.secs[name]
            if s['address'] <= address and address + size <= s['address'] + s['size']:
                at = s['offset'] + address - s['address']
                return name, self.data[at:at + size]
        return None, None
    def only(self, blob):
        """Address of the only copy of these bytes in .rodata, or None."""
        if blob not in self.copies:
            i = self.ro.find(blob)
            self.copies[blob] = None if i < 0 or self.ro.find(blob, i + 1) >= 0 else self.secs['.rodata']['address'] + i
        return self.copies[blob]

class Build:
    def __init__(self, node, blobs):
        self.node, self.objects = node, [unwind.Object(b) for b in blobs]
        self.exported, self.masked, self.funcs, self.homes = {}, {}, {}, {}
        for oi, obj in enumerate(self.objects):
            for i, (name, kind, shndx, _, _) in enumerate(obj.syms):
                if 0 < shndx < len(obj.sh) and name and kind != 3: self.exported.setdefault(obj.text(name), (oi, i))
    def resolve(self, oi, sym):
        if (oi, sym) not in self.homes:
            obj = self.objects[oi]; name, _, shndx, value, _ = obj.syms[sym]; o = oi
            if shndx == 0:
                hit = self.exported.get(obj.text(name))
                if hit: o, s = hit; _, _, shndx, value, _ = self.objects[o].syms[s]
            self.homes[oi, sym] = (o, shndx, value) if 0 < shndx < len(self.objects[o].sh) else None
        return self.homes[oi, sym]
    def candidates(self, size, fields, body):
        key = size, fields
        if key not in self.masked:
            g = collections.defaultdict(list)
            for start in self.node.by_size[size]: g[blank(self.node.body(start), fields)].append(start)
            self.masked[key] = g
        return self.masked[key].get(blank(body, fields), ())
    def static(self, oi, data, base):
        """Complete input section equal at base outside pointer slots, which must be empty on disk."""
        key = oi, data, base
        if key not in self.memo:
            obj = self.objects[oi]; h = obj.sh[data]; blob = bytes(obj.section(data)); ok = False
            if h[1] == 1 and h[5] and base % max(h[8], 1) == 0:
                ok = self.node.read(base, h[5])[1] == blob
            self.memo[key] = ok
        return self.memo[key]
    def edges(self, oi, section, at, size):
        """(field, operand kind, home, offset the operand adds) of direct references."""
        obj, out = self.objects[oi], []
        for ref, (kind, sym, addend) in obj.relocations(section).items():
            if at <= ref < at + size and kind in (2, 4, 9, 41, 42):
                home = self.resolve(oi, sym)
                if home: out.append((ref - at, kind, home, addend + 4))
        return out
    def run(self):
        node, self.memo, C, E = self.node, {}, {}, {}
        for oi, obj in enumerate(self.objects):
            for _, section, at, size in obj.functions():
                self.funcs[oi, section, at] = size
                if size not in node.by_size: continue
                body, fields = obj.body(section, at, size)
                if size - sum(w for _, w in fields) < MIN: continue
                got = self.candidates(size, fields, body)
                if not got or len(got) > CAP: continue
                got = {a for a in got if obj.relaxed(section, at, body, node.body(a))}
                if got: C[oi, section, at] = got
        raw = {f: len(v) for f, v in C.items()}
        for f in C: E[f] = self.edges(*f, self.funcs[f])
        def consistent(f, a, calls=True):
            code = node.body(a)
            for field, kind, (o, s, v), add in E[f]:
                to = a + field + 4 + struct.unpack_from('<i', code, field)[0]
                h = self.objects[o].sh[s]
                if kind in (9, 41, 42) and node.got[0] <= to < node.got[1]: continue
                if h[2] & 4:
                    if not calls: continue
                    if kind in (9, 41, 42): add = 0
                    t = o, s, v + add
                    if t in self.funcs:
                        if to not in node.fdes and not node.plt[0] <= to < node.plt[1]: return False
                        if to in node.fdes and t in C and to not in C[t]: return False
                        if to in node.fdes and node.fdes[to]['end'] - to != self.funcs[t] and t in C: return False
                elif h[2] & 0x10 and h[1] == 1 and kind == 2 and code[field - 1] & 0xc7 == 5:
                    blob = bytes(self.objects[o].section(s)); w = h[9] or 1; i = v + add
                    if not 0 <= i < len(blob) or self.objects[o].relocations(s): continue
                    value = blob[i:blob.find(b'\0', i) + 1] if h[2] & 0x20 and w == 1 else blob[i:i + w - i % w]
                    if node.read(to, len(value))[1] != value: return False
                elif not h[2] & 0x10 and self.objects[o].section_name(s).startswith(('.rodata', '.data.rel.ro')):
                    if kind == 2 and code[field - 1] & 0xc7 != 5: continue
                    base = to - v - (0 if kind != 2 else add)
                    if any(k[0] == 2 for k in self.objects[o].relocations(s).values()): continue  # jump table
                    if self.objects[o].sh[s][1] == 1 and not self.static(o, s, base): return False
            return True
        C = {f: {a for a in v if consistent(f, a, False)} for f, v in C.items()}
        C = {f: v for f, v in C.items() if v}
        content = {f: len(v) for f, v in C.items()}  # candidates left when only the data that operands reach decides
        for r in range(ROUNDS):
            drop = 0
            for f in list(C):
                keep = {a for a in C[f] if consistent(f, a)}
                drop += len(C[f]) - len(keep)
                C[f] = keep
            C = {f: v for f, v in C.items() if v}
            if not drop: break
        self.C, preds = C, {}
        named = collections.defaultdict(set)  # addresses that direct operands of functions with one raw candidate give
        for f, addrs in C.items():
            if content[f] != 1: continue
            a, = addrs; code = node.body(a)
            for field, kind, (o, s, v), add in E[f]:
                if self.objects[o].sh[s][2] & 4 and kind in (2, 4) and not add:
                    to = a + field + 4 + struct.unpack_from('<i', code, field)[0]
                    if to in C.get((o, s, v), ()): named[o, s, v].add(to)
        def target(o, s, v, add, length=None):
            h = self.objects[o].sh[s]
            if h[2] & 4:
                c = C.get((o, s, v)) if not add else None
                if c and raw[o, s, v] == 1: return 'fn-only', next(iter(c))
                if c and content[o, s, v] == 1: return 'fn-content', next(iter(c))
                if len(named.get((o, s, v), ())) == 1: return 'fn-operand', next(iter(named[o, s, v]))
                return None
            if self.objects[o].section_name(s).startswith('.rodata') and h[1] == 1 and not self.objects[o].relocations(s):
                blob = bytes(self.objects[o].section(s))
                if h[2] & 0x20: blob = blob[v + add:blob.find(b'\0', v + add) + 1]; off = 0
                else: off = v + add
                if len(blob) >= 8:
                    a = node.only(blob)
                    if a is not None: return 'ro1', a + off
            return None
        places = collections.defaultdict(set)
        for f, addrs in C.items():
            if raw[f] != 1: continue  # only a function with one possible address places what it refers to
            for a in addrs:
                code = node.body(a)
                for field, kind, (o, s, v), add in E[f]:
                    to = a + field + 4 + struct.unpack_from('<i', code, field)[0]; got = node.got[0] <= to < node.got[1]
                    if got and kind in (9, 41, 42):
                        t = target(o, s, v, 0)
                        if t: preds.setdefault((to, t[1]), ('got-' + t[0], a, field))
                        continue
                    h = self.objects[o].sh[s]
                    if h[2] & 0x14 or not self.objects[o].section_name(s).startswith('.data.rel.ro'): continue
                    if kind == 2 and code[field - 1] & 0xc7 != 5: continue
                    base = to - v - (0 if kind != 2 else add)
                    if self.static(o, s, base): places[o, s].add((base, a, field))
        self.near = []
        for f, addrs in C.items():
            for field, kind, (o, s, v), add in E[f]:
                h = self.objects[o].sh[s]
                if h[2] & 0x14 or not self.objects[o].section_name(s).startswith('.data.rel.ro'): continue
                slots, whole = [], True
                for at, (k, sym, x) in self.objects[o].relocations(s).items():
                    g = self.resolve(o, sym)
                    if k != 1 or not g: whole = False; break
                    if self.objects[g[0]].sh[g[1]][2] & 4:
                        if x or g not in C or g[0] != f[0]: whole = False; break
                        slots.append((at, C[g]))
                if not whole or not slots: continue
                picked = []
                for a in addrs:
                    code = node.body(a); to = a + field + 4 + struct.unpack_from('<i', code, field)[0]
                    if node.got[0] <= to < node.got[1] or kind == 2 and code[field - 1] & 0xc7 != 5: continue
                    base = to - v - (0 if kind != 2 else add)
                    if not self.static(o, s, base): continue
                    rows = []
                    for at, c in slots:
                        by = sorted(c, key=lambda x: abs(x - a))
                        d1, d2 = abs(by[0] - a), abs(by[1] - a) if len(by) > 1 else 1 << 40
                        if d1 > 4096 or d2 < 16 * max(d1, 1): rows = None; break
                        rows.append((base + at, by[0], a, field, d1, d2, len(addrs)))
                    if rows: picked.append(rows)
                if len(picked) == 1: self.near += picked[0]
        for (o, s), bases in places.items():
            for at, (kind, sym, addend) in self.objects[o].relocations(s).items():
                home = self.resolve(o, sym)
                if kind != 1 or not home: continue
                t = target(*home, addend)
                if t:
                    for base, a, field in sorted(bases): preds.setdefault((base + at, t[1]), (t[0], a, field))
        for slot, to, a, field, *_ in self.near: preds.setdefault((slot, to), ('fn-near', a, field))
        return preds

def main(name):
    t = time.time(); d = Path(sys.argv[1]) / name
    b = Build(NODE, [p.read_bytes() for p in sorted(d.iterdir())]); preds = b.run()
    (Path(sys.argv[2]) / f'{name}.json').write_text(json.dumps([[s, to, *w] for (s, to), w in sorted(preds.items())], sort_keys=True))
    return f'{name}: {len(b.objects)} objects, {len(b.C)} functions placed, {len(preds)} predictions, {time.time()-t:.0f}s'

if __name__ == '__main__':
    from concurrent.futures import ProcessPoolExecutor
    NODE = Node()
    with ProcessPoolExecutor(int(os.environ.get('JOBS', '3')), max_tasks_per_child=None) as pool:
        for line in pool.map(main, sys.argv[3:]): print(line, flush=True)
