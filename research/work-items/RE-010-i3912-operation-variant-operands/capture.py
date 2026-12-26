"""Compiled functions of one build that equal a window of #115 outside their relocation fields, with everything their operands
reach: functions (followed as far as #115 has a function of that size and code), constants, jump tables and Locations."""
import collections, gzip, hashlib, json, os, sys
from pathlib import Path
ROOT = next(p for p in Path(__file__).resolve().parents if (p / "research/byte-windows.json").is_file())
ITEMS = ROOT / "research/work-items"
sys.path[:0] = [str(ITEMS / "RE-001-node115-relocation-engine"), str(ITEMS / "RE-002-node115-data-objects"), str(ROOT / "tools")]
import engine, objects  # noqa
import unwind_compare_115 as uc
EXEC, LIMIT = objects.EXEC, 4096


def spans(kind, off):
    return {19: (off - 4, off + 12), 22: (off - 3, off + 4), 41: (off - 2, off + 4), 42: (off - 3, off + 4)}.get(kind, (off, off + 4))


def digest(body, holes):
    return hashlib.sha256(engine.masked(body, holes)).hexdigest()[:24]


class Shapes:
    """Which (size, holes, digest) exist among the functions of #115."""
    def __init__(self, image):
        self.i, self.memo = image, {}

    def has(self, size, holes, sha):
        key = size, sha
        if key not in self.memo:
            self.memo[key] = any(digest(self.i.read(a, size), holes) == sha for a in self.i.by_size.get(size, ()))
        return self.memo[key]


class Build:
    def __init__(self, objs, shapes):
        self.objs, self.shapes, self.globals, self.nodes, self.index, self.at = objs, shapes, {}, [], {}, {}
        for o in objs:
            for name, i in o.globals.items():
                self.globals.setdefault(name, (o, i))
            for _, f in o.funcs:
                self.at[id(o), f[3], f[4]] = f

    def home(self, o, sym):
        s = o.syms[sym]
        if 0 < s[3] < len(o.secs):
            return o, s
        hit = self.globals.get(s[0])
        return (hit[0], hit[0].syms[hit[1]]) if hit else (None, s)

    def node(self, o, s):
        """Number of a compiled function; its operands are read when the walk gets there."""
        key = id(o), s[3], s[4]
        if key not in self.index:
            body = o.body(s[3])[s[4]:s[4] + s[5]]
            holes = [spans(k, off - s[4]) for off, k, _, _ in o.rela(s[3]) if s[4] <= off < s[4] + s[5]]
            self.index[key] = len(self.nodes)
            self.nodes.append([s[0], len(body), holes, digest(body, holes), None])
            self.todo.append((self.index[key], o, s, body))
        return self.index[key]

    def referent(self, o, sym, delta, func=None, depth=0):
        h, s = self.home(o, sym)
        if h is None:
            return ["ext", s[0]]
        name, typ, flags, _, size, ent, _ = h.secs[s[3]]
        at = s[4] + delta
        if flags & EXEC:
            f = self.at.get((id(h), s[3], at))
            return ["fn", self.node(h, f)] if f else ["ext", s[0] or name]
        if flags & 0x400:
            return ["tls", s[0]]
        if typ == 8:
            return ["bss", s[5] or size]
        body = h.body(s[3])
        if not 0 <= at < len(body):
            return ["ext", s[0] or name]
        lo, hi = at, size
        if flags & objects.MERGE:
            hi = body.index(b"\0", at) + 1 if flags & objects.STRINGS else at - at % ent + ent
        elif s[5] and s[4] <= at < s[4] + s[5]:
            hi = s[4] + s[5]
        rows = [r for r in h.rela(s[3]) if lo <= r[0] < hi]
        if not rows:
            return ["bytes", body[lo:min(hi, lo + LIMIT)].hex()]
        if all(k == 2 for _, k, _, _ in rows):
            out = []
            for i, (off, _, q, add) in enumerate(rows if func and rows[0][0] == lo else ()):
                g, t = self.home(h, q)
                if off != lo + 4 * i or g is not func[0] or t[3] != func[1][3]:
                    break
                out.append(t[4] + add - (off - lo) - func[1][4])
            return ["table", out] if out else ["ext", "cells"]
        if depth > 3 or hi - lo > LIMIT or any(k != 1 for _, k, _, _ in rows):
            return ["ext", "large object"]
        data, links = bytearray(body[lo:hi]), []
        for off, k, q, add in rows:
            data[off - lo:off - lo + 8] = bytes(8)
            links.append([off - lo, self.referent(h, q, add, None, depth + 1)])
        return ["obj", bytes(data).hex(), links]

    def fields(self, o, f, body):
        tails = {off: end - off for off, (form, end, _) in engine.decode(body, 0)[0].items() if form in ("rip", "branch")}
        out = []
        for off, kind, sym, add in o.rela(f[3]):
            at = off - f[4]
            if not 0 <= at < f[5] or kind in (19, 22, 23):
                continue
            h, s = self.home(o, sym)
            if kind == 4 or kind in engine.GOT_KINDS:
                code = h is not None and h.secs[s[3]][2] & EXEC
                d = ["ext", s[0]] if h is None else self.referent(o, sym, 0) if code else ["got", self.referent(o, sym, 0)]
                out.append([at, kind, d])
            elif kind == 2:
                out.append([at, kind, self.referent(o, sym, add + tails.get(at, 4), (o, f))])
        return out

    def expand(self, force):
        """Read the operands of every new function that #115 can hold."""
        while self.todo:
            n, o, s, body = self.todo.pop()
            _, size, holes, sha, _ = self.nodes[n]
            if n not in force and not self.shapes.has(size, holes, sha):
                continue
            try:
                self.nodes[n][4] = self.fields(o, s, body)
            except ValueError:
                pass


def load(paths):
    seen = set()
    for top in map(Path, paths):
        for path in [top] if top.is_file() else sorted(top.rglob("*")):
            if not path.is_file() or path.suffix not in (".o", ".rlib", ".a", "") or path.stat().st_size < 64 or "no-opt" in path.name:
                continue
            if path.open("rb").read(4) not in (b"\x7fELF", b"!<ar"):
                continue
            for name, data in objects.archive(path):
                if data[:6] == b"\x7fELF\x02\x01" and data[16:20] == b"\x01\0\x3e\0" and (key := hashlib.sha256(data).digest()) not in seen:
                    seen.add(key)
                    yield objects.Object(name, data)


def capture(tag, out, paths, windows):
    """Writes OUT/TAG.json.gz: nodes, and per window [node, unwind fields that differ, SHA-256 of the body, relocations] of each instance."""
    image = engine.Image(); target = uc.load_target()
    by = collections.defaultdict(list)
    for a in windows:
        by[image.starts[a]].append((a, image.read(a, image.starts[a])))
    objs = list(load(paths)); b = Build(objs, Shapes(image)); hits = collections.defaultdict(list)
    for o in objs:
        frames = None
        for _, f in o.funcs:
            if f[5] not in by:
                continue
            body = o.body(f[3])[f[4]:f[4] + f[5]]
            rows = [(off - f[4], k, q, add) for off, k, q, add in o.rela(f[3]) if f[4] <= off < f[4] + f[5]]
            holes = [spans(k, off) for off, k, _, _ in rows]
            want = engine.masked(body, holes)
            same = [a for a, x in by[f[5]] if engine.masked(x, holes) == want]
            if not same:
                continue
            b.todo = []; n = b.node(o, f); b.expand({n})
            try:
                frames = frames or uc.Object(o.data); fr = frames.frame(f[3], f[4])
            except ValueError as e:
                fr = None; print("no unwind record read:", f[0], e)
            for a in same:
                u = ["no record"] if fr is None else uc.differences(fr, target.frame(a))
                padding = u == ["cfa"] and uc.cause(fr, target.frame(a)) == "padding"
                row = [n, ["padding"] if padding else u, hashlib.sha256(body).hexdigest(), sorted([off, k, add] for off, k, _, add in rows)]
                if row not in hits[a]:
                    hits[a].append(row)
    Path(out).mkdir(parents=True, exist_ok=True)
    doc = {"tag": tag, "objects": len(objs), "nodes": b.nodes, "hits": {hex(a): v for a, v in sorted(hits.items())}}
    (Path(out) / (tag + ".json.gz")).write_bytes(gzip.compress(json.dumps(doc, separators=(",", ":")).encode(), 6, mtime=0))
    print("capture %s: %d objects, %d windows, %d functions" % (tag, len(objs), len(hits), len(b.nodes)), flush=True)


if __name__ == "__main__":
    HERE = Path(__file__).resolve().parent
    capture(sys.argv[2], sys.argv[3], [sys.argv[1]], [int(a, 16) for a in (HERE / "windows.txt").read_text().split()])
