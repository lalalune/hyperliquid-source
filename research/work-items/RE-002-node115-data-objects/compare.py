#!/usr/bin/env python3
"""Pass 3: compare compiled data objects with the data node #115 reaches.

A compiled function is paired with a node FDE of the same length when all bytes
outside the relocation fields are equal. Each relocation of a pair then names
one compiled data object and, through the node's own operand, one node address.
The complete object is compared there:

* plain bytes must be equal;
* a PC-relative cell (jump table) must lead to the same offset of the paired
  function;
* a pointer must lead to a data object that is itself equal, or to an FDE whose
  body equals the function the compiled pointer names.

Nothing is searched for by content, and no target byte enters the compiled side.
"""
import argparse
import bisect
import collections
import hashlib
import json
import os
from pathlib import Path
import pickle
import struct

import objects
import scan

GOT = {9, 41, 42}
EQUAL, OPEN, CALLEE, DIFFERENT = 'equal', 'open', 'callee', 'different'
RANK = {EQUAL: 3, OPEN: 2, CALLEE: 1, DIFFERENT: 0}


def spans(rows, base, size):
    """Masked byte ranges for the relocations inside one function."""
    out = []
    for off, typ, _, _ in rows:
        o = off - base
        if typ in (41, 42):
            lo, hi = o - 2, o + 4
        elif typ in (19, 20):
            lo, hi = o - 4, o + 12
        elif typ == 22:
            lo, hi = o - 3, o + 4
        elif typ == 1 or typ == 24 or typ == 25:
            lo, hi = o, o + 8
        else:
            lo, hi = o, o + 4
        out.append((max(lo, 0), min(hi, size)))
    return tuple(out)


def masked(body, ranges):
    if not ranges:
        return bytes(body)
    body = bytearray(body)
    for lo, hi in ranges:
        body[lo:hi] = bytes(hi - lo)
    return bytes(body)


class Target:
    def __init__(self, node):
        self.node = node
        text = node.by['.text']
        self.by_size, self.start = collections.defaultdict(list), {}
        for s, e in node.functions():
            if text['address'] <= s < text['address'] + text['size']:
                body = node.data[text['offset'] + s - text['address']:text['offset'] + e - text['address']]
                self.by_size[e - s].append((s, body))
                self.start[s] = body
        self.rel, self.index = node.relocations(), {}
        self.slots = sorted(self.rel)
        refs = scan.load()['refs']
        self.insns = refs[1::5]      # ascending instruction addresses
        self.targets = refs[2::5]

    def pairs(self, body, ranges):
        key = (len(body), ranges)
        if key not in self.index:
            table = collections.defaultdict(list)
            for s, b in self.by_size.get(len(body), ()):
                table[masked(b, ranges)].append(s)
            self.index[key] = table
        return self.index[key].get(masked(body, ranges), ())

    def operand(self, place):
        """Address the instruction with a RIP-relative field at `place` refers to."""
        i = bisect.bisect_right(self.insns, place) - 1
        return self.targets[i] if i >= 0 and place - self.insns[i] < 12 else None

    def equal_at(self, body, ranges, va):
        b = self.start.get(va)
        return b is not None and len(b) == len(body) and masked(b, ranges) == masked(body, ranges)


class Comparer:
    """Compares the objects of one build and accumulates node ranges."""

    def __init__(self, target, tag):
        self.t, self.tag = target, tag
        self.objs, self.globals, self.memo, self.bodies = [], {}, {}, {}
        self.ranges = {}      # (va, size) -> record
        self.functions = {}   # node FDE -> best verdict over compiled candidates
        # bodies kept for registration: node FDE -> (symbol, body, [(offset, type, addend)]); DOBJ_KEEP names a list
        keep = os.environ.get('DOBJ_KEEP')
        self.keep = {int(x, 16) for x in Path(keep).read_text(encoding="utf-8").split()} if keep else set()
        self.kept = {}

    def add(self, obj):
        self.objs.append(obj)
        for name, i in obj.globals.items():
            self.globals.setdefault(name, (obj, i))

    def function(self, obj, sec, value):
        """Compiled function starting at (section, value): (body, masked ranges)."""
        key = (id(obj), sec, value)
        if key not in self.bodies:
            self.bodies[key] = None
            for _, s in obj.funcs:
                if s[3] == sec and s[4] == value:
                    rows = [r for r in obj.rela(sec) if value <= r[0] < value + s[5]]
                    self.bodies[key] = (obj.body(sec)[value:value + s[5]], spans(rows, value, s[5]))
                    break
        return self.bodies[key]

    def resolve(self, obj, sym):
        s = obj.syms[sym]
        if s[3] == 0 and s[0] in self.globals:
            obj, sym = self.globals[s[0]]
            s = obj.syms[sym]
        return (obj, s) if 0 < s[3] < len(obj.secs) else (None, s)

    def symbol(self, obj, sym, addend, node_base, ctx):
        """Verdict for: the node places (symbol) at node_base and uses symbol+addend."""
        home, s = self.resolve(obj, sym)
        if home is None:
            return OPEN
        sec = home.secs[s[3]]
        if sec[2] & objects.EXEC:
            if ctx and ctx[0] is home and ctx[1] == s[3]:
                return EQUAL if node_base - s[4] == ctx[2] else DIFFERENT
            fn = self.function(home, s[3], s[4] + (addend if s[1] == 3 else 0))
            at = node_base + (addend if s[1] == 3 else 0)
            if fn is None:
                return OPEN
            return EQUAL if self.t.equal_at(*fn, at) else CALLEE
        if sec[2] & 0x400:
            return OPEN
        return self.data(home, s[3], s[4] + addend, node_base + addend, ctx)

    def data(self, obj, sec, offset, va, ctx):
        """Compare the whole object that holds (section, offset), placed so offset is at va."""
        name, typ, flags, _, size, ent, _ = obj.secs[sec]
        body = obj.body(sec)
        if flags & objects.MERGE:
            if flags & objects.STRINGS:
                if not 0 <= offset < size:
                    return OPEN
                lo, hi = offset, body.index(b'\0', offset) + 1
            else:
                if not ent or not 0 <= offset < size:
                    return OPEN
                lo = offset - offset % ent
                hi = lo + ent
        else:
            lo, hi = 0, size
        base = va - offset        # node address of section offset 0
        rows = [r for r in obj.rela(sec) if lo <= r[0] < hi]
        local = ctx[2] if ctx and any(r[1] == 2 for r in rows) else 0
        key = (id(obj), sec, lo, base, local)
        if key in self.memo:
            return self.memo[key]
        self.memo[key] = EQUAL    # a cycle is settled by its other members
        node = self.t.node
        where = node.section(base + lo)
        if where is None or (where in ('.text', '.got', '.plt')):
            self.memo[key] = DIFFERENT
            return DIFFERENT
        if typ == 8:
            verdict = EQUAL if where in ('.bss', '.tbss') else DIFFERENT
            self.memo[key] = verdict
            return verdict
        try:
            image = node.read(base + lo, hi - lo)
        except ValueError:
            self.memo[key] = DIFFERENT
            return DIFFERENT
        # a pointer of the node where the compiled object has none is a difference, although the file bytes are zero
        inside = bisect.bisect_left(self.t.slots, base + hi) - bisect.bisect_left(self.t.slots, base + lo)
        if inside != sum(r[1] == 1 for r in rows):
            self.memo[key] = DIFFERENT
            return DIFFERENT
        verdict, plain, at, opened, callee = EQUAL, 0, lo, 0, 0
        normal = bytearray(body[lo:hi])   # compiled content: pointers zero, cells relative to the function section
        cells = words = 0
        for off, kind, sym, add in rows:
            width = 8 if kind == 1 else 4
            if body[at:off] != image[at - lo:off - lo]:
                verdict = DIFFERENT
                break
            plain += off - at
            at = off + width
            if kind == 1:
                words += 1
                normal[off - lo:off - lo + 8] = bytes(8)
                row = self.t.rel.get(base + off)
                if row is None:
                    v = DIFFERENT
                elif row[1]:
                    v = EQUAL if row[1] == obj.syms[sym][0] and row[2] == add else DIFFERENT
                else:
                    v = self.symbol(obj, sym, add, row[2] - add, None)
            elif kind == 2:
                cells += 1
                cell = struct.unpack_from('<i', image, off - lo)[0]
                v = self.symbol(obj, sym, add, base + off + cell - add, ctx)
                home, s = self.resolve(obj, sym)
                if v == EQUAL and not (ctx and home is ctx[0] and s[3] == ctx[1]):
                    v = OPEN
                else:
                    normal[off - lo:off - lo + 4] = struct.pack('<I', s[4] + add & 0xffffffff)
            else:
                v = OPEN
            if v == DIFFERENT:
                verdict = DIFFERENT
                break
            opened += v == OPEN
            callee += v == CALLEE
        else:
            if body[at:hi] != image[at - lo:hi - lo]:
                verdict = DIFFERENT
            else:
                plain += hi - at
                if callee:
                    verdict = CALLEE
                elif opened:
                    verdict = OPEN
        self.memo[key] = verdict
        if verdict != DIFFERENT and hi > lo:
            row = (verdict, name.split('.')[1] if name.startswith('.') else name, cells, words, opened, callee,
                   local if cells else 0, hashlib.sha256(normal).digest())
            old = self.ranges.get((base + lo, hi - lo))
            if old is None or RANK[verdict] > RANK[old[0]]:
                self.ranges[(base + lo, hi - lo)] = row
        return verdict

    def explain(self, obj, sym, offset, va):
        """Short reason why a data object differs: (class, compiled text, node text)."""
        home, s = self.resolve(obj, sym)
        node = self.t.node
        sec, at = s[3], s[4] + offset
        name, typ, flags, _, size, _, _ = home.secs[sec]
        rows = [r for r in home.rela(sec) if r[0] >= at - at % 8 and r[1] == 1] if flags & 1 else []
        body = home.body(sec)
        try:
            if any(r[1] == 2 for r in home.rela(sec)):
                return 'jump table', '', ''
            if not rows:
                end = body.find(b'\0', at) if flags & objects.STRINGS else size
                mine, theirs = body[at:end][:60], node.read(va, min(end - at, 60))
                kind = 'text' if mine and all(32 <= c < 127 for c in mine) else 'constant'
                return kind, repr(mine)[2:-1], repr(theirs)[2:-1]
            off, _, sy, add = rows[0]
            h2, s2 = self.resolve(home, sy)
            row = self.t.rel.get(va + off - at)
            if h2 is None or h2.secs[s2[3]][2] & objects.EXEC:
                return 'vtable or function pointer', '', ''
            if row is None:
                return 'pointer missing in the node', '', ''
            n1 = struct.unpack_from('<Q', body, off + 8)[0] if off + 16 <= size else 0
            n2 = struct.unpack('<Q', node.read(va + off - at + 8, 8))[0]
            if not (0 < n1 < 4096 and 0 < n2 < 4096):
                return 'record', '', ''
            mine = h2.body(s2[3])[s2[4] + add:s2[4] + add + n1]
            theirs = node.read(row[2], n2)
            if mine.endswith(b'.rs') and theirs.endswith(b'.rs'):
                a = struct.unpack_from('<II', body, off + 16)
                b = struct.unpack('<II', node.read(va + off - at + 16, 8))
                kind = 'location: path and position' if a != b and mine != theirs else \
                    'location: position' if a != b else 'location: path' if mine != theirs else 'location: equal'
                return kind, f'{mine.decode()}:{a[0]}:{a[1]}', f'{theirs.decode()}:{b[0]}:{b[1]}'
            return 'text', repr(mine[:90])[2:-1], repr(theirs[:90])[2:-1]
        except (ValueError, struct.error, UnicodeDecodeError, IndexError):
            return 'other', '', ''

    def run(self, limit=None):
        t = self.t
        done, distinct = set(), 0
        for obj in self.objs:
            for _, s in obj.funcs:
                sec, value, size = s[3], s[4], s[5]
                if not obj.secs[sec][2] & objects.EXEC:
                    continue
                rows = [r for r in obj.rela(sec) if value <= r[0] < value + size]
                body = obj.body(sec)[value:value + size]
                ranges = spans(rows, value, size)
                found = t.pairs(body, ranges)
                if not found:
                    continue
                distinct += 1
                plain = size - sum(h - l for l, h in ranges)
                for va in found:
                    counts, reasons = collections.Counter(), []
                    for off, typ, sym, add in rows:
                        o = off - value
                        if typ not in (2, 4, 9, 41, 42):
                            continue
                        disp = struct.unpack_from('<i', t.start[va], o)[0]
                        place = va + o + disp - add      # node address of symbol, or of its GOT slot
                        home, s2 = self.resolve(obj, sym)
                        is_got = typ == 9 or (typ in (41, 42) and t.start[va][o - 2:o] == body[o - 2:o])
                        code = home is None or home.secs[s2[3]][2] & objects.EXEC
                        if is_got:
                            row = t.rel.get(place + add + 4)
                            if row is None or row[1]:
                                continue
                            place = row[2]
                            add = 0
                        if code:
                            continue
                        # the field's addend is -4 minus the immediate bytes that follow it,
                        # so the referenced offset comes from the decoded instruction
                        target = None if is_got else t.operand(va + o)
                        if not is_got and target is None:
                            continue  # field outside the decoded .text instructions
                        use = 0 if is_got else target - place
                        v = self.symbol(obj, sym, use, place, (obj, sec, va - value))
                        counts[v] += 1
                        if v == DIFFERENT and len(reasons) < 6 and plain >= 64:
                            reasons.append(self.explain(obj, sym, use, place + use))
                    verdict = min(counts, key=RANK.get, default=EQUAL)
                    old = self.functions.get(va)
                    new = (verdict, sum(counts.values()), counts[DIFFERENT], plain, s[0], reasons)
                    if old is None or (RANK[new[0]], -new[2]) > (RANK[old[0]], -old[2]):
                        self.functions[va] = new
                    if va in self.keep and verdict == EQUAL and va not in self.kept:
                        self.kept[va] = (s[0], bytes(body), [(off - value, typ, add) for off, typ, _, add in rows])
        return distinct


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('tag')
    ap.add_argument('paths', nargs='+', type=Path)
    args = ap.parse_args()
    target = Target(scan.Node())
    c = Comparer(target, args.tag)
    for obj in objects.load(args.paths):
        c.add(obj)
    distinct = c.run()
    out = scan.CACHE / 'compare'
    out.mkdir(parents=True, exist_ok=True)
    with (out / f'{args.tag}.pickle').open('wb') as handle:
        pickle.dump({'tag': args.tag, 'ranges': c.ranges, 'functions': c.functions, 'kept': c.kept}, handle)
    by = collections.Counter()
    for (va, size), row in c.ranges.items():
        by[row[0], target.node.section(va)] += size
    verdicts = collections.Counter(v[0] for v in c.functions.values() if v[1])
    print(json.dumps({'tag': args.tag, 'objects': len(c.objs), 'paired_compiled_functions': distinct,
                      'node_functions': len(c.functions), 'node_functions_with_data': dict(verdicts),
                      'bytes': {f'{k[0]} {k[1]}': v for k, v in sorted(by.items())}}))


if __name__ == '__main__':
    main()
