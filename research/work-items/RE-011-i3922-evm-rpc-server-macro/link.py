"""Resolve every relocation of the committed compiled functions against node #115.

For a compiled function placed at a target address, each relocation field of the
target gives one address. This checks what is at that address:
  equal    the object or function our build refers to is there, byte for byte
           outside its own relocation fields, and those resolve too
  open     a symbol our build has no body for (std, jemalloc, libc)
  differs  a function our build has, but compiled to other bytes than the target's
  wrong    data our build refers to is not what the target has there
A function counts as resolved only with no wrong reference.
"""
import collections, json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
WIDTH = {'abs64': 8}


def plain(name):
    name = re.sub(r'\.llvm\.\d+$', '', name)
    return re.sub(r'(?<![0-9])Cs[0-9A-Za-z]+_(?=\d)', 'Cs_', name)


class Linker:
    def __init__(self, target, nodes, blob):
        self.T, self.N, self.memo = target, nodes, {}
        self.blob = blob

    def body(self, n):
        n = self.N[n]
        return self.blob[n['offset']:n['offset'] + n['size']]

    def same(self, n, base):
        """Bytes equal outside relocation fields at this address."""
        node = self.N[n]
        if not self.T.mapped(base, node['size']):
            return False
        if node['code'] and self.T.fde.get(base) != base + node['size']:
            return False
        f = [(r[0], WIDTH.get(r[1], 4)) for r in node['relocations']]
        return self.T.masked(base, node['size'], f) == self.body(n)

    def where(self, n, base, r):
        """Target address of the thing the relocation refers to, minus its inner offset."""
        off, kind, add, name, node, at, _ = r
        p = base + off
        if kind == 'pc32':
            return self.T.i32(p) + p + 4 - at
        if kind == 'got':
            slot = self.T.i32(p) + p + 4
            return self.T.rel.get(slot, 'import ' + self.T.imp[slot] if slot in self.T.imp else None)
        if kind == 'abs64':
            v = self.T.rel.get(p)
            return None if v is None else v - at
        return None

    def ok(self, n, base):
        """Greatest fixed point: equal bytes and no wrong reference anywhere below."""
        k = (n, base)
        if k not in self.memo:
            self.memo[k] = self.same(n, base)
            if self.memo[k] and any(self.status(n, base, r)[0] == 'wrong' for r in self.N[n]['relocations']):
                self.memo[k] = False
        return self.memo[k]

    def status(self, n, base, r):
        off, kind, add, name, node, at, _ = r
        if kind not in ('pc32', 'got', 'abs64'):
            return 'open', None, name
        w = self.where(n, base, r)
        if w is None:
            return 'wrong', None, name
        if node is None:
            return 'open', w, name
        if node < 0:
            return 'differs' if w in self.T.fde else 'wrong', w, name
        if isinstance(w, str):
            return 'wrong', w, name
        if self.N[node]['code']:
            if at:
                inside = node == n and w == base
                return ('equal' if inside else 'open' if w in self.T.fde else 'wrong'), w, name
            return ('equal' if self.ok(node, w) else 'differs' if w in self.T.fde else 'wrong'), w, name
        return ('equal' if self.ok(node, w) else 'wrong'), w, name

    def settle(self):
        """Repeat until no optimistic assumption made inside a cycle has changed."""
        while True:
            bad = [k for k, v in self.memo.items() if v and any(
                self.status(*k, r)[0] == 'wrong' for r in self.N[k[0]]['relocations'])]
            if not bad:
                return
            for k in bad:
                self.memo[k] = False


def load(here=HERE):
    return json.load(open(here + '/objects.json')), open(here + '/objects.bin', 'rb').read()


def place(L, addresses):
    """{address: [(node, references)]} for every resolved placement."""
    size = collections.defaultdict(list)
    for a in addresses:
        size[L.T.fde[a] - a].append(a)
    pairs = [(n, a) for n, d in enumerate(L.N) if d['code'] for a in size.get(d['size'], ()) if L.same(n, a)]
    for n, a in pairs:
        L.ok(n, a)
    L.settle()
    out = collections.defaultdict(list)
    for n, a in pairs:
        out[a].append((n, L.ok(n, a), [(r, L.status(n, a, r)) for r in L.N[n]['relocations']]))
    return out
