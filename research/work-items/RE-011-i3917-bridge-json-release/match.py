#!/usr/bin/env python3
"""match.py STEP OUT.json.gz WINDOWS FOLDER...: compiled functions of one build that equal a function of #115 outside their relocation fields.

For each function in the list WINDOWS the best such copy is kept whole: code, relocations, what every operand refers to in the object (bytes, tables,
the code of a callee without its own fields) and the unwind record. release.py compares them."""
import collections
import gzip
import hashlib
import json
import struct
import sys
from pathlib import Path

ROOT = next(p for p in Path(__file__).resolve().parents if (p / 'research/byte-windows.json').is_file())
ITEMS = ROOT / 'research/work-items'
sys.path[:0] = [str(ITEMS / 'RE-001-node115-relocation-engine'), str(ITEMS / 'RE-002-node115-data-objects'), str(ROOT / 'tools')]
import engine  # noqa: E402
import objects  # noqa: E402
import unwind_compare_115 as uc  # noqa: E402
import elf_index  # noqa: E402
LIMIT = 4096


def spans(kind, off):
    """The bytes that belong to a relocation field, with those a linker may rewrite."""
    return {19: (off - 4, off + 12), 22: (off - 3, off + 4), 41: (off - 2, off + 4), 42: (off - 3, off + 4)}.get(kind, (off, off + 4))


def digest(body, holes):
    return hashlib.sha256(engine.masked(body, holes)).hexdigest()[:24]


class Build:
    def __init__(self, objs):
        self.globals, self.at = {}, {}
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

    def code(self, o, f):
        body = o.body(f[3])[f[4]:f[4] + f[5]]
        holes = [spans(k, off - f[4]) for off, k, _, _ in o.rela(f[3]) if f[4] <= off < f[4] + f[5]]
        return ['fn', f[0], len(body), holes, digest(body, holes)]

    def referent(self, o, sym, delta, func=None, depth=0):
        """What a relocation refers to: fn, bytes, table (offsets into func), obj (bytes with pointers), bss, tls or ext (only a name)."""
        h, s = self.home(o, sym)
        if h is None:
            return ['ext', s[0]]
        name, typ, flags, _, size, ent, _ = h.secs[s[3]]
        at = s[4] + delta
        if flags & objects.EXEC:
            f = self.at.get((id(h), s[3], at))
            return self.code(h, f) if f else ['ext', s[0] or name]
        if flags & 0x400:
            return ['tls', s[0]]
        if typ == 8:
            return ['bss', s[5] or size]
        body = h.body(s[3])
        if not 0 <= at < len(body):
            return ['ext', s[0] or name]
        lo, hi = at, size
        if flags & objects.MERGE:
            hi = body.index(b'\0', at) + 1 if flags & objects.STRINGS else at - at % ent + ent
        elif s[5] and s[4] <= at < s[4] + s[5]:
            hi = s[4] + s[5]
        rows = [r for r in h.rela(s[3]) if lo <= r[0] < hi]
        if not rows:
            return ['bytes', body[lo:min(hi, lo + LIMIT)].hex()]
        if all(k == 2 for _, k, _, _ in rows):
            out = []
            for i, (off, _, q, add) in enumerate(rows if func and rows[0][0] == lo else ()):
                g, t = self.home(h, q)
                if off != lo + 4 * i or g is not func[0] or t[3] != func[1][3]:
                    break
                out.append(t[4] + add - (off - lo) - func[1][4])
            return ['table', out] if out else ['ext', 'cells']
        if depth > 3 or hi - lo > LIMIT or any(k != 1 for _, k, _, _ in rows):
            return ['ext', 'large object']
        data, links = bytearray(body[lo:hi]), []
        for off, k, q, add in rows:
            data[off - lo:off - lo + 8] = bytes(8)
            links.append([off - lo, self.referent(h, q, add, None, depth + 1)])
        return ['obj', bytes(data).hex(), links]

    def fields(self, o, f, body):
        tails = {off: end - off for off, (form, end, _) in engine.decode(body, 0)[0].items() if form in ('rip', 'branch')}
        out = []
        for off, kind, sym, add in o.rela(f[3]):
            at = off - f[4]
            if not 0 <= at < f[5]:
                continue
            h, s = self.home(o, sym)
            name = s[0] or (h.secs[s[3]][0] if h else '')
            if kind == 4 or kind in engine.GOT_KINDS:
                to = self.referent(o, sym, 0)
                to = to if h is None or h.secs[s[3]][2] & objects.EXEC else ['got', to]
            elif kind == 2:
                to = self.referent(o, sym, add + tails.get(at, 4), (o, f))
            else:
                to = ['ext', name]
            out.append([at, kind, add, name, to])
        return out


def frame(o, section, offset):
    """The unwind record of a compiled function as tools/unwind_compare_115.py reads it: FDE length and program, CIE, name of the personality
    routine, exception table and the names of its types. Bytes are written as hex."""
    f = o.frame(section, offset)
    return f and {**{k: v.hex() if isinstance(v, bytes) else v for k, v in f.items() if k != 'start'}, 'filters': f['filters'] and sorted(f['filters'].items())}


def load(paths):
    seen = set()
    for top in map(Path, paths):
        for path in [top] if top.is_file() else sorted(top.rglob('*')):
            if not path.is_file() or path.suffix not in ('.o', '.rlib', '.a', '') or path.stat().st_size < 64 or 'no-opt' in path.name:
                continue
            if path.open('rb').read(4) not in (b'\x7fELF', b'!<ar'):
                continue
            for name, data in objects.archive(path):
                if data[:6] == b'\x7fELF\x02\x01' and data[16:20] == b'\x01\0\x3e\0' and (key := hashlib.sha256(data).digest()) not in seen:
                    seen.add(key)
                    yield objects.Object(name, data)


def main(step, out, windows, paths):
    image, target = engine.Image(), uc.load_target()
    by = collections.defaultdict(list)
    for a in windows:
        by[image.starts[a]].append((a, image.read(a, image.starts[a])))
    objs = list(load(paths))
    build, found = Build(objs), collections.defaultdict(list)
    for o in objs:
        unwind = None
        for _, f in o.funcs:
            if f[5] not in by:
                continue
            body = o.body(f[3])[f[4]:f[4] + f[5]]
            holes = [spans(k, off - f[4]) for off, k, _, _ in o.rela(f[3]) if f[4] <= off < f[4] + f[5]]
            want = engine.masked(body, holes)
            same = [a for a, x in by[f[5]] if engine.masked(x, holes) == want]
            if not same:
                continue
            unwind = unwind if unwind is not None else uc.Object(o.data)
            row = {'object': o.name, 'symbol': f[0], 'code': body.hex(), 'fields': build.fields(o, f, body), 'unwind': frame(unwind, f[3], f[4])}
            for a in same:
                if row not in found[a]:
                    found[a].append(row)
    doc = {'step': step, 'objects': len(objs), 'found': {'%#x' % a: v for a, v in sorted(found.items())}}
    Path(out).write_bytes(gzip.compress(json.dumps(doc, separators=(',', ':')).encode(), 6, mtime=0))
    print('%s: %d objects, %d windows' % (step, len(objs), len(found)), flush=True)


if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2], [int(x, 16) for x in Path(sys.argv[3]).read_text().split()], sys.argv[4:])
