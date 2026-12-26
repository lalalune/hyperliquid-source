"""Two windows of #115 side by side (Pairs of RE-011-i3917-bridge-compiled-instances)."""
import collections
import struct
import sys
from capture import ITEMS, engine  # noqa: E402
AUDIT = ITEMS / "RE-001-node115-operand-content-audit"


class Pairs:
    """What distinguishes two windows with the same instructions: the operands followed in both, to the first pair that differs."""

    def __init__(self, image):
        sys.path.insert(1, str(AUDIT))
        import node
        self.i, self.nd, self.memo = image, node.Node(image), {}

    def info(self, a):
        if a not in self.memo:
            size = self.i.starts[a]
            code, fields = self.i.read(a, size), engine.decode(self.i.read(a, size), a)[0]
            ops = [(off, form, a + end + struct.unpack_from("<i", code, off)[0]) for off, (form, end, _) in sorted(fields.items()) if form in ("rip", "branch")]
            self.memo[a] = engine.masked(code, [(off, off + 4) for off, *_ in ops]), [(off, form, self.i.got.get(t, self.i.plt.get(t, t))) for off, form, t in ops]
        return self.memo[a]

    def jumps(self, t, f):
        out = []
        while self.i.section(t + 4 * len(out)) == ".rodata":
            v = t + struct.unpack("<i", self.i.read(t + 4 * len(out), 4))[0] - f
            if not 0 <= v < self.i.starts[f]:
                break
            out.append(v)
        return out

    def data(self, x, y, fx, fy, q, path, depth=0):
        i, nd = self.i, self.nd
        if x == y or 0 <= x - fx == y - fy < i.starts[fx]:  # the second: a jump to the same place inside both functions
            return []
        if x in i.starts and y in i.starts:
            q.append((x, y, path))
            return []
        a, b = i.section(x), i.section(y)
        if a != b or a == ".bss":
            return [(path, "static" if a == b else "section", x, y)]
        if a == ".rodata" and depth == 0:
            s, t = self.jumps(x, fx), self.jumps(y, fy)
            m = min(len(s), len(t))
            if m > 2:
                return [] if s[:m] == t[:m] else [(path, "jump table", x, y)]
        if a == ".rodata" or depth > 3:
            return [] if nd.show(x) == nd.show(y) else [(path, "text or constant", x, y)]
        if nd.loc(x) or nd.loc(y):
            return [] if nd.loc(x) == nd.loc(y) else [(path, "Location", x, y)]
        out = []
        for o in range(0, 64, 8):
            p, r = i.relative(x + o), i.relative(y + o)
            if o >= 32 and p in i.starts and r in i.starts and i.relative(x) in i.starts and i.starts[p] != i.starts[r]:
                break
            if p is None and r is None:
                if i.read(x + o, 8) == i.read(y + o, 8):
                    continue
                return out if o >= 24 else out + [(path, "text or constant", x, y)]
            if p is None or r is None:
                return out if o >= 24 else out + [(path, "text or constant", x, y)]
            out += self.data(p, r, fx, fy, q, path + ("*%d" % o,), depth + 1)
        return out

    def differ(self, a, b, depth=12):
        """[(path of operand offsets, kind, address here, address there)]"""
        seen, q, out = set(), collections.deque([(a, b, ())]), []
        while q:
            x, y, path = q.popleft()
            if x == y or (x, y) in seen:
                continue
            seen.add((x, y))
            (mx, rx), (my, ry) = self.info(x), self.info(y)
            if mx != my or [r[:2] for r in rx] != [r[:2] for r in ry]:
                out.append((path, "function body", x, y))
                continue
            for (o, _, s), (_, _, t) in zip(rx, ry):
                if s == t or (s, t) in seen:
                    continue
                if isinstance(s, str) or isinstance(t, str):
                    out.append((path + (o,), "import", s, t))
                elif s in self.i.starts and t in self.i.starts:
                    if len(path) < depth:
                        q.append((s, t, path + (o,)))
                else:
                    seen.add((s, t))
                    out += self.data(s, t, x, y, q, path + (o,))
        return out
