"""Compare every function of a build with every uncompared or only partly equal #115 function of the same length."""
import collections, hashlib, re, struct
from objects import Obj
import target as T

strip = lambda n: re.sub(r"17h[0-9a-f]{16}E.*$", "", n)


def tail(p):
    """crate/src/file.rs of a panic path."""
    m = re.search(r"([^/]+/(?:src|benches|tests|examples)/.*\.rs)$", p) or re.search(r"([^/]+/[^/]+\.rs)$", p)
    s = m[1] if m else p
    return re.sub(r"^([A-Za-z0-9_-]+?)-\d+\.\d+\.\d+[^/]*/", r"\1/", s)


COPY = re.compile(r".*?(?:registry/src/[^/]+/|z_vendor/|z_forks/|/vendor/)([\w-]+?)(?:-\d+\.\d+\.\d+[^/]*)?/")


def same_file(a, b):
    """One source file, also when the node builds a vendored copy of the crate and the harness the one from crates.io."""
    return COPY.sub(r"\1/", a) == COPY.sub(r"\1/", b)


class Build:
    def __init__(self, paths):
        self.objs = []
        for p in paths:
            d = open(p, "rb").read()
            if d[:4] == b"\x7fELF" and d[18] == 62:
                self.objs.append(Obj(d))
        self.funcs, self.index = {}, {}
        self.emitted = 0
        for o in self.objs:
            for n, t, b, sec, val, size in o.sym:
                if b and t == 1 and sec:
                    self.index.setdefault(n, (o, sec, val, 1, size))
        for o in self.objs:
            for names, sec in o.functions():
                body, rels = o.body(sec), o.rels(sec)
                self.emitted += 1
                for n in names:
                    self.index.setdefault(n, (o, sec, 0, 2, 0))
                key = (body, tuple((r[0], r[1], r[2]) for r in rels))
                f = self.funcs.setdefault(key, [set(), []])
                f[0].update(names)
                if len(f[1]) < 12:
                    f[1].append((o, sec))

    def jumps(self, o, sec, off, size, va):
        """A switch table: every entry leads to the same offset of the function that starts at self.here."""
        rows = [r for r in o.rels(sec) if off <= r[0] < off + size]
        for at, k, add, si in rows:
            s = o.sym[si]
            if k != 2 or s[3] != self.section:
                return "?", "switch table"
            t = T.at(va + at - off, 4)
            if t is None or va + at - off + struct.unpack("<i", t)[0] != self.here + s[4] + add:
                return "!", "switch table"
        return "=", "switch table"

    def data(self, o, sec, off, size, va, depth=0):
        """Does the target hold the same data at va? ('=', text) / ('!', text) / ('?', text)"""
        flags = o.sh[sec][2]
        if o.sh[sec][1] == 8 or flags & 1 and not o.name[sec].startswith(".data.rel.ro"):
            return "?", "writable"
        raw = o.body(sec)[off:off + size]
        if not raw:
            return "?", "empty"
        rels = [(r[0] - off, r) for r in o.rels(sec) if off <= r[0] < off + size]
        if rels and all(r[1][1] == 2 for r in rels):
            return self.jumps(o, sec, off, size, va)
        if not rels:
            t = T.at(va, len(raw))
            show = raw[:60].decode("latin1") if all(32 <= b < 127 for b in raw[:60]) else raw[:12].hex()
            return ("=" if t == raw else "!"), "data " + show
        if len(rels) == 1 and rels[0][0] == 0 and len(raw) == 24:
            n, l, c = struct.unpack_from("<QII", raw, 8)
            _, _, add, si = rels[0][1]
            s = o.sym[si]
            f = o.body(s[3])[s[4] + add:s[4] + add + n] if s[3] else b""
            if f.endswith(b".rs"):
                got = T.location(va)
                mine = (tail(f.decode()), l, c)
                if got is None:
                    return "!", "location %s:%d:%d vs none" % mine
                g = (tail(got[0]), got[1], got[2])
                if g == mine:
                    return "=", "location %s:%d:%d" % g
                return ("~" if same_file(g[0], mine[0]) else "!"), "location %s:%d:%d vs %s:%d:%d" % (mine + (got[0],) + g[1:])
        t = T.at(va, len(raw))
        if t is None:
            return "!", "table"
        fix = {i for x, _ in rels for i in range(x, x + 8)}
        if any(x != y for i, (x, y) in enumerate(zip(raw, t)) if i not in fix):
            return "!", "table"
        if depth > 1:
            return "?", "table"
        worst = "="
        for x, (_, k, add, si) in rels:
            p = T.REL.get(va + x)
            if p is None:
                return "!", "table slot"
            v, _ = self.symbol(o, si, add, p, depth + 1)
            if v != "=":
                worst = "!" if v == "!" or worst == "!" else "?"
        return worst, "table"

    def symbol(self, o, si, add, va, depth=0):
        """Compare what symbol+add refers to with target address va."""
        name, typ, _, sec, val, size = o.sym[si]
        if not sec:
            if name not in self.index or name.startswith("_rjem_"):
                return "?", "extern " + name + " @%x" % va
            o, sec, val, typ, size = self.index[name]
        if o.sh[sec][2] & 4:
            body, rels = o.body(sec), o.rels(sec)
            if val + add:
                return "?", "inside code"
            end = T.FDE.get(va)
            if end is None:
                return "!", "call %s: no function at %x" % (strip(name), va)
            if end - va == len(body) and T.code_equal(va, body, rels):
                return "=", "call " + strip(name)
            return "!", "call %s: other code at %x" % (strip(name), va)
        if typ == 3:
            return self.data(o, sec, val + add, o.sh[sec][9] if o.sh[sec][2] & 0x10 and not o.sh[sec][2] & 0x20 else 1 << 30, va, depth)
        if add:
            return self.data(o, sec, val + add, max(size - add, 0), va, depth)
        return self.data(o, sec, val, size or 1 << 30, va, depth)

    def sites(self, a, o, sec, rows):
        out = []
        self.here, self.section = a, sec
        for (off, k, add, relax), r in zip(rows, o.rels(sec)):
            va = T.dest(a, off, k, add, relax)
            if va is None:
                out.append(("?", "tls" if k in (19, 22, 23) else "got", None))
                continue
            typ = o.sym[r[3]][1]
            if k in (2, 4) and typ == 3 and not o.sh[o.sym[r[3]][3]][2] & 4:
                v = self.symbol(o, r[3], add + 4, va + add + 4)
            else:
                v = self.symbol(o, r[3], 0, va)
            out.append(v + (va,))
        return out

    def run(self, want, votes=None, known=()):
        """want: {start: end}. Returns hits and the number of registered windows reproduced."""
        by = collections.defaultdict(list)
        for a, b in want.items():
            by[b - a].append(a)
        ctrl = collections.defaultdict(list)
        for a, b in known:
            ctrl[b - a].append(a)
        hits, again = {}, set()
        for (body, rk), (names, places) in self.funcs.items():
            n = len(body)
            lit = n - 4 * len(rk)
            if lit < 16:
                continue
            first = min((r[0] for r in rk), default=n)
            pre = body[:max(0, first - 4)]
            for a in by.get(n, ()):
                if T.D[a + T.SH:a + T.SH + len(pre)] != pre:
                    continue
                q = T.code_equal(a, body, rk)
                if not q:
                    continue
                best = None
                for o, sec in places:
                    s = self.sites(a, o, sec, q[0])
                    score = sum(x[0] == "!" for x in s) * 1000 - sum(x[0] == "=" for x in s)
                    if best is None or score < best[0]:
                        best = (score, s, sorted(x for x, y in o.functions() if y == sec)[0])
                hits.setdefault(a, []).append(dict(body=body, rels=q[0], literal=q[1], names=best[2] + sorted(names - set(best[2]))[:6],
                                                   sites=best[1], score=best[0]))
            if votes is not None and lit >= 60:
                for a in ctrl.get(n, ())[:4000]:
                    if T.D[a + T.SH:a + T.SH + len(pre)] != pre:
                        continue
                    q = T.code_equal(a, body, rk)
                    if not q:
                        continue
                    again.add(a)
                    o, sec = places[0]
                    for (off, k, add, relax), r in zip(q[0], o.rels(sec)):
                        s = o.sym[r[3]]
                        if not s[3] and s[0] not in self.index:
                            va = T.dest(a, off, k, add, relax)
                            if va is not None:
                                votes.setdefault(s[0], collections.Counter())[va] += 1
        for a in hits:
            hits[a].sort(key=lambda h: (h["score"], -h["literal"]))
            del hits[a][4:]
        return hits, again
