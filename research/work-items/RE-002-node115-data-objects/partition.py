#!/usr/bin/env python3
"""Pass 2: partition the data sections of node #115 into objects, from the target alone.

Every byte gets at most one kind. A kind is assigned only by a rule that can be
decided from the target: relocations, references made by code, and the content
the rule names. README.md states the rules. Bytes no rule covers are reported.
"""
import bisect
import collections
import re
import struct

import scan

PTR = {'.text': 'T', '.rodata': 'R', '.data.rel.ro': 'D', '.data': 'W', '.bss': 'B', '.got': 'G', '.tdata': 'L', '.plt': 'P'}
RS = re.compile(rb'[\w./@+<>: -]+\.rs')
TYPEINFO = {'_ZTVN10__cxxabiv117__class_type_infoE': 16, '_ZTVN10__cxxabiv120__si_class_type_infoE': 24,
            '_ZTVN10__cxxabiv119__pointer_type_infoE': 32, '_ZTVN10__cxxabiv120__function_type_infoE': 16}
VMI = '_ZTVN10__cxxabiv121__vmi_class_type_infoE'


def printable(raw):
    """UTF-8 text without control characters other than tab, newline, return and escape."""
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError:
        return False
    return all(c >= ' ' and c != '\x7f' or c in '\t\n\r\x1b' for c in text)


class Partition:
    def __init__(self, node, cache):
        self.node, self.cache = node, cache
        self.rel = node.relocations()
        self.spans = {name: (node.by[name]['address'], node.by[name]['address'] + node.by[name]['size'])
                      for name in ('.rodata', '.data.rel.ro', '.data')}
        self.raw = {name: node.raw(name) for name in self.spans}
        refs = cache['refs']
        self.code, self.width = collections.defaultdict(set), collections.defaultdict(set)
        for fn, _, target, width, kind in zip(*[iter(refs)] * 5):
            self.code[target].add(kind)
            if width and kind != scan.CALL:
                self.width[target].add(width)
        self.pointers = {v for t, n, v in self.rel.values() if t == 8}
        self.objects = []     # (start, end, kind)
        self.conflicts = collections.Counter()
        self.owner = {name: bytearray(hi - lo) for name, (lo, hi) in self.spans.items()}
        self.kinds = ['']

    def starts(self, name):
        lo, hi = self.spans[name]
        return sorted({a for a in self.code if lo <= a < hi} | {a for a in self.pointers if lo <= a < hi} | {lo})

    def paint(self, name, start, end, kind):
        """Give [start, end) to `kind` unless an earlier, stronger rule holds any byte."""
        lo, hi = self.spans[name]
        if not lo <= start < end <= hi:
            return False
        own = self.owner[name]
        if any(own[start - lo:end - lo]):
            self.conflicts[name, kind] += 1
            return False
        if kind not in self.kinds:
            self.kinds.append(kind)
        own[start - lo:end - lo] = bytes([self.kinds.index(kind)]) * (end - start)
        self.objects.append((start, end, kind))
        return True

    def word(self, va):
        for name, (lo, hi) in self.spans.items():
            if lo <= va and va + 8 <= hi:
                return struct.unpack_from('<Q', self.raw[name], va - lo)[0]
        return 0     # past the end of a section: never part of a record

    def slot(self, va):
        """One letter for an 8-byte slot: pointer section, X for a symbol, 0 or n for plain words."""
        row = self.rel.get(va)
        if row is None:
            return '0' if self.word(va) == 0 else 'n'
        return 'X' if row[1] else PTR.get(self.node.section(row[2]), '?')

    def text(self, va, size):
        lo, hi = self.spans['.rodata']
        return self.raw['.rodata'][va - lo:va - lo + size] if lo <= va and size >= 0 and va + size <= hi else None

    def is_slice(self, va):
        """(pointer, length) pair that names UTF-8 text in .rodata."""
        if self.slot(va) != 'R' or self.slot(va + 8) not in 'n0':
            return False
        size = self.word(va + 8)
        raw = self.text(self.rel[va][2], size) if size < 1 << 20 else None
        return raw is not None and printable(raw) and size > 0

    # records in pointer-bearing sections: each returns the byte length or 0

    def location(self, va, end):
        if va + 24 > end or self.slot(va) != 'R':
            return 0
        size, (line, col) = self.word(va + 8), struct.unpack('<II', struct.pack('<Q', self.word(va + 16)))
        if self.slot(va + 8) != 'n' or self.slot(va + 16) != 'n' or size > 4096 or not line or not col or col > 4096:
            return 0
        raw = self.text(self.rel[va][2], size)
        return 24 if raw and RS.fullmatch(raw) else 0

    def rust_vtable(self, va, end):
        if va + 24 > end or self.slot(va) not in 'T0' or self.slot(va + 8) not in '0n' or self.slot(va + 16) != 'n':
            return 0
        size, align = self.word(va + 8), self.word(va + 16)
        if align & align - 1 or align > 4096 or size >= 1 << 30 or size % align:
            return 0
        at = va + 24
        while at + 8 <= end and (self.slot(at) == 'T' or self.slot(at) == 'D' and self.slot(self.rel[at][2]) in 'T0'):
            at += 8
        if self.slot(va) == '0' and at == va + 24:
            return 0
        return at - va

    def typeinfo(self, va, end):
        row = self.rel.get(va)
        if not row or not row[1].startswith('_ZTVN10__cxxabi') or row[2] != 16:
            return 0
        size = TYPEINFO.get(row[1], 0)
        if row[1] == VMI and va + 24 <= end:
            size = 24 + 16 * (self.word(va + 16) >> 32)
        return size if va + size <= end else 0

    def cxx_vtable(self, va, end):
        """offset-to-top (zero or negative), type info, then functions; groups repeat."""
        at = va
        while at + 16 <= end:
            top = self.word(at)
            if self.slot(at) not in '0n' or not (top == 0 or top > 1 << 63) or self.slot(at + 8) != 'D' \
                    or not self.typeinfo(self.rel[at + 8][2], self.spans['.data.rel.ro'][1]):
                break
            at += 16
            while at + 8 <= end and (self.slot(at) in 'TP' or self.slot(at) == 'X' or self.slot(at) == '0'
                                     and not (at + 16 <= end and self.slot(at + 8) == 'D')):
                at += 8
        return at - va

    def metadata(self, va, end):
        """tracing_core::Metadata: name, target, fields, module, file and line."""
        if va + 120 > end:
            return 0
        p = ''.join(self.slot(va + 8 * i) for i in range(15))
        if p[9] != 'D' or p[8] not in 'WB' or not all(self.is_slice(va + 8 * i) for i in (2, 4, 10, 12)):
            return 0
        file = self.text(self.rel[va + 96][2], self.word(va + 104))
        return 120 if RS.fullmatch(file) else 0

    def waker_like(self, va, end):
        """Seven functions and three offsets: tokio's raw task table."""
        if va + 80 > end or any(self.slot(va + 8 * i) != 'T' for i in range(7)):
            return 0
        return 80 if all(self.slot(va + 56 + 8 * i) == 'n' and self.word(va + 56 + 8 * i) < 1 << 20 for i in range(3)) else 0

    def slices(self, va, end):
        at = va
        while at + 16 <= end and self.is_slice(at):
            at += 16
        return at - va

    def functions(self, va, end):
        at = va
        while at + 8 <= end and self.slot(at) == 'T':
            at += 8
        return at - va

    def strings(self, va, end):
        """Pointers to text without lengths (C names or a compiler lookup table); null cells allowed."""
        at = last = va
        while at + 8 <= end and (self.slot(at) in 'R0'):
            if self.slot(at) == 'R':
                last = at + 8
            at += 8
        return last - va

    RECORDS = (('panic location', 'location'), ('C++ type info', 'typeinfo'), ('C++ vtable', 'cxx_vtable'),
               ('tracing metadata', 'metadata'), ('tokio task table', 'waker_like'), ('Rust vtable', 'rust_vtable'),
               ('string slices', 'slices'), ('function pointer table', 'functions'), ('string pointer table', 'strings'))

    def pointer_section(self, name):
        starts, (_, hi) = self.starts(name), self.spans[name]
        for start, end in zip(starts, starts[1:] + [hi]):
            at = min((start + 7) & ~7, end)
            if at > start:
                self.paint(name, start, at, 'bytes smaller than a word')
            while at + 8 <= end:
                for kind, method in self.RECORDS:
                    size = getattr(self, method)(at, end)
                    if size:
                        self.paint(name, at, at + size, kind)
                        at += size
                        break
                else:
                    # one record of no known shape: up to the next reference
                    last = stop = end - (end - at) % 8
                    while stop - 8 >= at and self.slot(stop - 8) == '0':
                        stop -= 8
                    pointers = sum(x in self.rel for x in range(at, stop, 8))
                    if stop > at:
                        self.paint(name, at, stop, 'struct with pointers, type undecided' if pointers
                                   else 'plain words, type undecided')
                    if last > stop:
                        self.paint(name, stop, last, 'zero words after a record' if stop > at or at > start
                                   else 'zero words, referenced')
                    at = last
                    break
            if at < end:
                self.paint(name, at, end, 'bytes smaller than a word')

    def rodata(self):
        name = '.rodata'
        lo, hi = self.spans[name]
        raw = self.raw[name]
        starts = self.starts(name)
        self.clipped = 0
        for _, start, cells in self.cache['tables']:
            # a cell of the next object can decode as an in-function target by chance
            following = starts[bisect.bisect_right(starts, start)] if start < starts[-1] else hi
            end = min(start + 4 * cells, following)
            self.clipped += end != start + 4 * cells
            self.paint(name, start, end - (end - start) % 4, 'jump table')
        # exact text extents: (pointer, length) slots in relocated sections
        for slot, (typ, sym, value) in sorted(self.rel.items()):
            if typ == 8 and lo <= value < hi and self.node.section(slot) in ('.data.rel.ro', '.data') \
                    and slot & 7 == 0 and slot + 16 <= max(s[1] for s in self.spans.values()):
                try:
                    if self.is_slice(slot):
                        self.cover(value, value + self.word(slot + 8), 'text, length from a slice')
                except (StopIteration, struct.error):
                    pass
        for start, end in zip(starts, starts[1:] + [hi]):
            own = self.owner[name]
            at = start
            while at < end and own[at - lo]:
                at += 1
            stop = at
            while stop < end and not own[stop - lo]:
                stop += 1
            if at == stop:
                continue
            widths = self.width.get(start, ())
            if widths and at == start:
                size = max(widths)
                if start + size <= stop:
                    self.paint(name, start, start + size, 'constant loaded by code')
                    at = start + size
            self.residue(start, at, stop)
        # whatever lies behind a known object inside one reference interval
        own, at = self.owner[name], 0
        while (at := own.find(0, at)) >= 0:
            stop = at
            while stop < len(own) and not own[stop]:
                stop += 1
            self.residue(None, lo + at, lo + stop)
            at = stop

    def cover(self, start, end, kind):
        """Paint the free parts of [start, end): string slices may overlap in merged text."""
        own, lo = self.owner['.rodata'], self.spans['.rodata'][0]
        at = start
        while at < end:
            while at < end and own[at - lo]:
                at += 1
            stop = at
            while stop < end and not own[stop - lo]:
                stop += 1
            if stop > at:
                self.paint('.rodata', at, stop, kind)
            at = stop

    def residue(self, start, at, stop):
        name = '.rodata'
        lo = self.spans[name][0]
        raw = self.raw[name][at - lo:stop - lo]
        if not raw:
            return
        if not raw.strip(b'\0'):
            referenced = start == at
            self.paint(name, at, stop, 'zero bytes, referenced' if referenced else
                       'alignment zeros' if len(raw) < 64 else 'zero bytes, not referenced')
            return
        if start == at and self.series(at, raw):
            return
        body = raw.rstrip(b'\0')
        zeros = len(raw) - len(body)
        parts = body.split(b'\0')
        if printable(body) and (len(body) >= 4 or start == at):
            self.paint(name, at, at + len(body), 'text, referenced' if start == at else 'text, not referenced')
        elif all(p and printable(p) for p in parts) and sum(map(len, parts)) >= 4 * len(parts):
            self.paint(name, at, at + len(body), 'NUL-separated text')
        else:
            m = re.match(rb'[\x20-\x7e\t\n\r]{8,}', body)
            if start == at and m and m.end() < len(body):
                self.paint(name, at, at + m.end(), 'text, referenced')
                self.paint(name, at + m.end(), stop, 'binary data behind text')
                return
            self.paint(name, at, stop, 'binary data, referenced' if start == at else 'binary data, not referenced')
            return
        if zeros:
            self.paint(name, stop - zeros, stop, 'alignment zeros' if zeros < 64 else 'zero bytes, not referenced')

    def series(self, at, raw):
        """Tables decided by arithmetic, and i32 tables relative to their own start."""
        for fmt, width, label in (('d', 8, 'f64'), ('Q', 8, 'u64'), ('I', 4, 'u32'), ('f', 4, 'f32')):
            for first in (0, 1):
                count = 0
                while (count + 1) * width <= len(raw):
                    try:
                        if struct.pack('<' + fmt, float(f'1e{count + first}') if label[0] == 'f' else 10 ** (count + first)) \
                                != raw[count * width:(count + 1) * width]:
                            break
                    except (struct.error, OverflowError):
                        break
                    count += 1
                if count >= 6:
                    self.paint('.rodata', at, at + count * width, f'powers of ten, {label}')
                    if count * width < len(raw):
                        self.residue(None, at + count * width, at + len(raw))
                    return True
        if at % 4 == 0 and scan.LEA in self.code.get(at, ()):
            lo, hi = self.spans['.rodata']
            count = 0
            while 4 * count + 4 <= len(raw):
                to = at + struct.unpack_from('<i', raw, 4 * count)[0]
                if to == at or not (lo <= to < hi and printable(self.raw['.rodata'][to - lo:to - lo + 2])):
                    break
                count += 1
            if count >= 2:
                self.paint('.rodata', at, at + 4 * count, 'relative string table')
                if 4 * count < len(raw):
                    self.residue(None, at + 4 * count, at + len(raw))
                return True
        return False

    def run(self):
        self.pointer_section('.data.rel.ro')
        self.pointer_section('.data')
        self.rodata()
        self.objects.sort()
        return self

    def summary(self):
        out = {}
        for name, (lo, hi) in self.spans.items():
            rows = collections.defaultdict(lambda: [0, 0])
            for start, end, kind in self.objects:
                if lo <= start < hi:
                    rows[kind][0] += 1
                    rows[kind][1] += end - start
            rows['(no rule)'] = [0, hi - lo - sum(r[1] for r in rows.values())]
            out[name] = dict(sorted(rows.items(), key=lambda r: -r[1][1]))
        return out


if __name__ == '__main__':
    p = Partition(scan.Node(), scan.load()).run()
    for section, rows in p.summary().items():
        print(section, p.spans[section][1] - p.spans[section][0])
        for kind, (count, size) in rows.items():
            print(f'  {kind:42} {count:7} {size:9}')
    print(dict(p.conflicts))
