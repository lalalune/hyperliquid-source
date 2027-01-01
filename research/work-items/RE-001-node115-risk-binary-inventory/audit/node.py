"""The #115 side: does it hold a compiled referent at an address, and what does it hold there."""
import bisect, hashlib, json, lzma, struct
import lib
from lib import ROOT, mask, printable, location, placeholder
EQUAL, PATHLINE, DIFFERS, PLACE, OPEN = 'equal', 'only a path or line difference', 'differs', 'never compiled', 'not recorded in the evidence'
RANK = {EQUAL: 0, OPEN: 1, PATHLINE: 2, PLACE: 3, DIFFERS: 4}


class Node:
    def __init__(self, image):
        self.i = image
        self.parts = []
        for line in lzma.open(ROOT / 'research/work-items/RE-002-node115-data-objects/objects.tsv.xz', 'rt').read().splitlines()[1:]:
            c = line.split('\t'); self.parts.append((int(c[0], 16), int(c[1]), c[2] if len(c) > 2 else ''))
        self.parts.sort(); self.lows = [p[0] for p in self.parts]

    def read(self, va, n):
        try: return self.i.read(va, n)
        except ValueError: return None

    def fn_same(self, d, va):
        """A function: equal body outside its own operands. None when the build has no body to compare."""
        if va not in self.i.starts: return False
        if d[0] != 'fn': return None
        if d[4] is None: return self.i.starts[va] == d[2] or False
        return self.i.starts[va] == d[2] and hashlib.sha256(mask(self.i.read(va, d[2]), d[3])).hexdigest()[:24] == d[4]

    def loc(self, va):
        """(file, line, column) of a core::panic::Location at va."""
        p, raw = self.i.relative(va), self.read(va, 24)
        if p is None or raw is None: return None
        n, line, col = struct.unpack_from('<QII', raw, 8); t = self.read(p, n) if 3 < n < 400 else None
        return (t.decode('utf-8', 'replace'), line, col) if t and t.endswith(b'.rs') and line and col else None

    def judge(self, d, va, start):
        """(class, note) of a compiled referent against address va, for an operand of the window at start."""
        k = d[0]
        if k in ('ext', 'deep', 'cells', 'tls', 'outside', 'loop'): return OPEN, 'referent has no content in the build: ' + str(d[1:2])
        if k == 'fn':
            s = self.fn_same(d, va)
            return (EQUAL, '') if s else (DIFFERS, 'function body')
        if k == 'fnset':
            for size, holes, sha in d[2]:
                if self.i.starts.get(va) == size and hashlib.sha256(mask(self.i.read(va, size), holes)).hexdigest()[:24] == sha: return EQUAL, ''
            return DIFFERS, 'function body of ' + d[1]
        if k == 'said':
            r = EQUAL if d[1] == 'equal' else PATHLINE if self.loc(va) else DIFFERS      # same code, so the compiled operand is a Location too
            return r, 'as the packet states: ' + d[2]
        if k == 'bss':
            return (EQUAL, 'zero-filled static') if self.i.section(va) == '.bss' else (DIFFERS, 'not in .bss')
        if k == 'bytes':
            raw = bytes.fromhex(d[1]); have = self.read(va, len(raw))
            if have == raw: return EQUAL, ''
            if placeholder(raw): return PLACE, 'placeholder text of %d bytes' % len(raw)
            a, b = printable(raw), printable(have or b'')
            if a and b and a.rstrip('\0').endswith('.rs'): return PATHLINE, 'path'
            return DIFFERS, 'bytes'
        if k == 'big':
            have = self.read(va, d[1])
            if d[2] == 'linked': return OPEN, 'large linked object'
            return (EQUAL, '') if have and hashlib.sha256(have).hexdigest()[:24] == d[2] else (DIFFERS, 'bytes')
        if k == 'table':
            raw = self.read(va, 4 * len(d[1]))
            got = [va + e - start for e in struct.unpack('<%di' % len(d[1]), raw)] if raw else None
            return (EQUAL, '') if got == d[1] else (DIFFERS, 'jump table')
        if k == 'got':
            slot = self.i.got.get(va)
            return self.judge(d[2], slot, start) if isinstance(slot, int) else (OPEN, 'GOT')
        if k == 'obj':
            want = location(d)
            if want:
                have = self.loc(va)
                if have == want: return EQUAL, ''
                return (PATHLINE, 'Location') if have else (DIFFERS, 'not a Location')
            raw = bytes.fromhex(d[1]); have = self.read(va, len(raw))
            if have is None: return DIFFERS, 'unmapped'
            out = (EQUAL, '')
            holes = {o for o, _ in d[2]}
            for i in range(0, len(raw) - 7, 8):
                if i in holes: continue
                if self.i.relative(va + i) is not None: return DIFFERS, 'pointer at +%d' % i
                if have[i:i + 8] != raw[i:i + 8]: out = max(out, (DIFFERS, 'word at +%d' % i), key=lambda x: RANK[x[0]])
            if len(raw) % 8 and have[len(raw) & ~7:] != raw[len(raw) & ~7:]: out = DIFFERS, 'tail'
            for o, sub in d[2]:
                to = self.i.relative(va + o)
                if to is None: r = DIFFERS, 'no pointer at +%d' % o
                else:
                    if sub[0] == 'bytes' and o + 16 <= len(raw) and o + 8 not in holes:      # a slice: only its length counts
                        n = struct.unpack_from('<Q', raw, o + 8)[0]
                        if 2 * n < len(sub[1]): sub = ['bytes', sub[1][:2 * n]]
                    r = self.judge(sub, to, start)
                    if r[0] != EQUAL: r = r[0], '+%d: %s' % (o, r[1])
                out = max(out, r, key=lambda x: RANK[x[0]])
            return out
        if k == 'strings':                                                       # table of (pointer, length)
            for n, h in enumerate(d[1]):
                want, to = bytes.fromhex(h), self.i.relative(va + 16 * n)
                size = self.read(va + 16 * n + 8, 8)
                if to is None or struct.unpack('<Q', size)[0] != len(want) or self.read(to, len(want)) != want: return DIFFERS, 'text %d' % n
            return EQUAL, ''
        return OPEN, 'unknown descriptor ' + k

    def show(self, va, size=None, depth=0):
        """What #115 holds at va, in words."""
        sec = self.i.section(va)
        if sec is None: return 'unmapped'
        if sec == '.text': return 'fn %#x' % va
        if sec == '.bss': return '.bss'
        l = self.loc(va)
        if l: return 'Location %s:%d:%d' % l
        p = self.i.relative(va)
        if p is not None or sec == '.data.rel.ro':
            out = []
            for i in range(8 if depth == 0 else 2):
                q, w = self.i.relative(va + 8 * i), self.read(va + 8 * i, 8)
                if w is None or i and self.loc(va + 8 * i): break
                n = self.read(va + 8 * i + 8, 8)
                n = struct.unpack('<Q', n)[0] if n and self.i.relative(va + 8 * i + 8) is None else None
                if q is None: out.append(str(struct.unpack('<Q', w)[0]))
                elif self.i.section(q) == '.text': out.append('fn %#x' % q)
                else:
                    t = printable(self.read(q, n)) if n and n < 300 and self.read(q, n) else None
                    out.append(json.dumps(t, ensure_ascii=False, sort_keys=True) if t else '&%#x' % q)
            return 'object [%s]' % ', '.join(out)
        if size is None:
            j = bisect.bisect_right(self.lows, va) - 1
            size = self.parts[j][0] + self.parts[j][1] - va if j >= 0 and va < self.parts[j][0] + self.parts[j][1] else 16
        raw = self.read(va, min(size, 120)); t = printable(raw)
        return json.dumps(t, ensure_ascii=False, sort_keys=True) if t else 'hex:' + raw[:48].hex() + ('...' if size > 48 else '')
