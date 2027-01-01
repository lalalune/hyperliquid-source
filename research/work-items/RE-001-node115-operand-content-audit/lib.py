"""Shared parts of the content audit: what a compiled operand refers to, and whether #115 holds the same there."""
import gzip, hashlib, json, re, struct, sys
from collections import defaultdict
from pathlib import Path
ROOT = next(p for p in Path(__file__).resolve().parents if (p / 'research/byte-windows.json').is_file())
sys.path[:0] = [str(ROOT / 'research/work-items/RE-001-node115-relocation-engine'), str(ROOT / 'research/work-items/RE-002-node115-data-objects'), str(ROOT / 'tools')]
import objects  # noqa: E402
PC32, PLT32, GOT, TLS = 2, 4, {9, 41, 42}, {19, 22, 23}
LIMIT = 4096


def spans(kind, off):
    """Bytes of an instruction that linking may change."""
    return {19: (off - 4, off + 12), 22: (off - 3, off + 4), 41: (off - 2, off + 4), 42: (off - 3, off + 4)}.get(kind, (off, off + 4))


def mask(body, holes):
    b = bytearray(body)
    for lo, hi in holes:
        lo, hi = max(lo, 0), min(hi, len(b))
        b[lo:hi] = bytes(max(hi - lo, 0))
    return bytes(b)


class Compiled:
    """Referents in a set of objects of one build. Descriptors: ["bytes", hex] ["table", [entries]] ["fn", name, size, [holes], sha]
    ["obj", hex with zero links, [[offset, descriptor]]] ["bss", size] ["ext", name] ["big", size, sha] ["loop"]"""

    def __init__(self, objs):
        self.objs, self.globals = objs, {}
        for o in objs:
            for name, i in o.globals.items():
                self.globals.setdefault(name, (o, i))

    def home(self, o, sym):
        s = o.syms[sym]
        if 0 < s[3] < len(o.secs):
            return o, s
        hit = self.globals.get(s[0])
        return (hit[0], hit[0].syms[hit[1]]) if hit else (None, s)

    def function(self, o, s):
        b = o.body(s[3])[s[4]:s[4] + s[5]]
        holes = [spans(k, off - s[4]) for off, k, _, _ in o.rela(s[3]) if s[4] <= off < s[4] + s[5]]
        return ['fn', s[0], len(b), holes if len(b) <= LIMIT else [], hashlib.sha256(mask(b, holes)).hexdigest()[:24] if len(b) <= LIMIT else None]

    def code(self, o, sec, at):
        for _, f in o.funcs:
            if f[3] == sec and f[4] == at:
                return f

    def referent(self, o, sym, delta, func=None, depth=0):
        """What `symbol + delta` names. func = (object, function symbol) of the reader, for jump tables."""
        h, s = self.home(o, sym)
        if h is None:
            return ['ext', s[0]]
        name, typ, flags, _, size, ent, _ = h.secs[s[3]]
        at = s[4] + delta
        if flags & objects.EXEC:
            f = s if s[1] == 2 and delta == 0 else self.code(h, s[3], at)
            return self.function(h, f) if f else ['ext', s[0] or name]
        if flags & 0x400:
            return ['tls', s[0]]
        if typ == 8:
            return ['bss', s[5] or size]
        body = h.body(s[3])
        if not 0 <= at < len(body):
            return ['outside', s[0] or name, at, len(body)]
        lo, hi = at, size
        if flags & objects.MERGE:
            hi = body.index(b'\0', at) + 1 if flags & objects.STRINGS else at - at % ent + ent
        elif s[5] and s[4] <= at < s[4] + s[5]:
            hi = s[4] + s[5]
        rows = [r for r in h.rela(s[3]) if lo <= r[0] < hi]
        if not rows:
            return ['bytes', body[lo:hi].hex()] if hi - lo <= LIMIT else ['big', hi - lo, hashlib.sha256(body[lo:hi]).hexdigest()[:24]]
        if all(k == 2 for _, k, _, _ in rows):
            if func and rows[0][0] == lo:
                out = []
                for i, (off, _, q, add) in enumerate(rows):
                    g, t = self.home(h, q)
                    if off != lo + 4 * i or g is not func[0] or t[3] != func[1][3]:
                        break
                    out.append(t[4] + add - (off - lo) - func[1][4])
                if out:
                    return ['table', out]
            return ['cells', len(rows)]
        if depth > 3:
            return ['deep']
        data, links = bytearray(body[lo:hi]), []
        for off, k, q, add in rows:
            if k != 1:
                return ['cells', len(rows)]
            data[off - lo:off - lo + 8] = bytes(8)
            links.append([off - lo, self.referent(h, q, add, None, depth + 1)])
        return ['obj', bytes(data).hex(), links] if hi - lo <= LIMIT else ['big', hi - lo, 'linked']

    def fields(self, o, f, tails):
        """[[offset, kind, referent]] of one function; tails: offset -> distance from the field to the instruction's end."""
        out = []
        for off, kind, sym, add in o.rela(f[3]):
            at = off - f[4]
            if not 0 <= at < f[5]:
                continue
            if kind in TLS:
                continue
            h, s = self.home(o, sym)
            if kind == PLT32 or kind in GOT:
                out.append([at, kind, ['call', s[0], self.function(h, s) if h and s[1] == 2 else None] if kind == PLT32 or h is None or h.secs[s[3]][2] & objects.EXEC
                            else ['got', s[0], self.referent(o, sym, 0, None)]])
            elif kind == PC32:
                out.append([at, kind, self.referent(o, sym, add + tails.get(at, 4), (o, f))])
        return out


def printable(raw):
    try:
        t = raw.decode()
    except UnicodeDecodeError:
        return None
    return t if t and all(c.isprintable() or c in '\n\t' for c in t) else None


def show(d):
    """One line for a descriptor."""
    if d is None:
        return '-'
    k = d[0]
    if k == 'bytes':
        t = printable(bytes.fromhex(d[1]))
        return json.dumps(t, ensure_ascii=False, sort_keys=True) if t else 'hex:' + d[1][:96] + ('...' if len(d[1]) > 96 else '')
    if k == 'table':
        return 'jump table %d: %s' % (len(d[1]), ','.join(map(str, d[1][:8])))
    if k == 'fn':
        return 'fn %s (%d B)' % (short(d[1]), d[2])
    if k == 'fnset': return 'fn ' + d[1]
    if k == 'said': return '(content not kept)'
    if k == 'strings': return 'texts ' + ', '.join(show(['bytes', h]) for h in d[1][:6])
    if k == 'obj':
        loc = location(d)
        if loc:
            return 'Location %s:%d:%d' % loc
        raw = bytes.fromhex(d[1])
        return 'object %d B: %s' % (len(raw), '; '.join('+%d->%s' % (o, show(x)) for o, x in d[2])) 
    if k == 'call':
        return 'call ' + short(d[1])
    return ' '.join(map(str, d))


def short(name):
    return re.sub(r'17h[0-9a-f]{16}E?(\.llvm\.\d+)?$', '', name or '?')


def location(d):
    if d and d[0] == 'obj' and len(d[1]) == 48 and len(d[2]) == 1 and d[2][0][0] == 0 and d[2][0][1][0] == 'bytes':
        raw, text = bytes.fromhex(d[1]), bytes.fromhex(d[2][0][1][1])
        n, line, col = struct.unpack_from('<QII', raw, 8)
        if 3 < n <= len(text) and text[:n].endswith(b'.rs') and line and col:
            return text[:n].decode(), line, col
    return None


MADE_UP = re.compile(rb'(?:len_?\d+|^[a-z]\d\d)_([a-z])\1*$')


def placeholder(raw):
    """Text that only has the right length: a run of one letter, or a name such as opt_len_20_aaaaaaaaa."""
    return len(raw) >= 4 and len(set(raw)) == 1 and chr(raw[0]).isalpha() or bool(MADE_UP.search(raw))


def clean(d):
    """A Location whose path starts in the home folder of the machine that built it, without the name of that folder."""
    if d and d[0] == 'got': return [d[0], d[1], clean(d[2])]
    l = location(d)
    if not l or not l[0].startswith('/Users/'): return d
    path = ('~/' + l[0].split('/', 3)[3]).encode()
    return ['obj', (bytes(8) + struct.pack('<QII', len(path), l[1], l[2])).hex(), [[0, ['bytes', path.hex()]]]]
