"""What every relocation field of a compiled transport function names, and whether #115 holds that at the field's address.

A compiled function counts for a window when its code equals #115 outside its relocation fields. For each of its fields
this module computes the address the same field has in #115 and compares what the compiled symbol is with what #115 has
there:
  code      the compiled callee's code equals the function that starts at the address, outside its own fields
  data      the compiled constant, string, table or static equals the bytes at the address, pointers followed
  import    the symbol is undefined in the build and #115 reaches the dynamic import of the same name
  jemalloc  an allocator entry point at its registered address
  tls       a thread-local offset: the field value is compared across windows, not here
  self      a field that stays inside the function
An empty proof means that the names and the address are known but the compiled side is a stand-in or has no body.
"""
import bisect
import re
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'RE-006-node115-transport-4of4-dec24-data-wave1'))
import data  # noqa: E402
placer, uc = data.placer, data.uc
DATA = ('.rodata', '.data.rel.ro', '.data', '.bss')
data.DATA = DATA[:3]  # statics of .data are compared by the rule that data.py has for constants and tables
TLS = {19: 'TLSGD', 20: 'TLSLD', 21: 'DTPOFF32', 22: 'GOTTPOFF', 23: 'TPOFF32'}


class Image(data.Image):
    def __init__(self):
        super().__init__()
        t = self.target
        names = [n for n, _, _ in t._symtab('.dynsym', '.dynstr')]
        s = t.secs['.rela.dyn']
        self.imports = {at: names[info >> 32] for at, info, _ in
                        struct.iter_unpack('<QQq', t.data[s['offset']:s['offset'] + s['size']])
                        if info & 0xffffffff in (1, 6)}
        s = t.secs['.rela.plt']
        self.plt = {t.secs['.plt']['address'] + 16 * (i + 1): names[info >> 32] for i, (_, info, _) in
                    enumerate(struct.iter_unpack('<QQq', t.data[s['offset']:s['offset'] + s['size']]))}
        self.ranges = sorted((s['address'], s['address'] + s['size'], n) for n, s in t.secs.items() if s['address'])
        self.entries = sorted(t.fdes)

    def where(self, va):
        i = bisect.bisect_right(self.ranges, (va, 1 << 63, '')) - 1
        return self.ranges[i][2] if i >= 0 and va < self.ranges[i][1] else ''


def tidy(name):
    return re.sub(r'17h[0-9a-f]{16}E|\.llvm\.\d+|anon\.[0-9a-f]+\.\d+', '', name)


def content(image, build, obj, owner, first, last, base, start, offset, sec):
    """Whether #115 holds obj's section bytes [first, last) at base, with table entries and pointers resolved."""
    raw = bytearray(obj.section(owner)[first:last])
    if not raw:  # .bss
        return image.where(base) == '.bss' and obj.sh[owner][1] == 8
    if image.section(base, len(raw)) is None:
        return False
    for place, (how, to, plus) in sorted(obj.relocations(owner).items()):
        if not first <= place < last:
            continue
        inside, target = place - first, obj.syms[to]
        if how == placer.PC32 and target[2] == sec:
            raw[inside:inside + 4] = struct.pack('<i', start - offset + target[3] + plus - base - inside)
        elif how == placer.ABS64 and base + inside in image.pointer:
            if not data.slot_equal(image, build, obj, to, plus, image.pointer[base + inside]):
                return False
        else:
            return False
    return image.read(base, len(raw)) == raw


def fields(image, build, obj, sec, offset, size, start):
    code = image.target.body(start, size)
    for at, (kind, index, add) in sorted(obj.relocations(sec).items()):
        if not offset <= at < offset + size:
            continue
        name, what, owner, value, length = obj.syms[index]
        field, place = at - offset, start + at - offset
        text = tidy(obj.text(name) if name else obj.section_name(owner) if owner < len(obj.sh) else '')
        row = {'window': start, 'field': field, 'kind': kind, 'addend': add, 'via': 'direct', 'dest': '', 'name': text,
               'proof': ''}
        value32 = struct.unpack_from('<i', code, field)[0]
        if kind in TLS:
            row.update(via='tls', dest=str(value32 - add), proof='tls')
            yield row
            continue
        if kind not in placer.KINDS:
            row['via'] = f'kind {kind}'
            yield row
            continue
        s = place + value32 - add
        if image.where(s) == '.got':
            row['via'] = 'got'
            if s in image.imports:
                row.update(dest=image.imports[s], proof='import' if not owner and image.imports[s] == text else '')
                yield row
                continue
            s = image.pointer.get(s)
            if s is None:
                yield row
                continue
        elif s in image.plt:
            row.update(via='plt', dest=image.plt[s], proof='import' if not owner and image.plt[s] == text else '')
            yield row
            continue
        local = kind == placer.PC32 or kind == placer.PLT32
        named = s + add + 4 if what == placer.SECTION and local else s
        row['dest'] = hex(named)
        short = re.sub(r'^_rjem_(je_)?', '', text)
        found = (obj, owner, value, length, what) if owner else build.find(obj.text(name)) if name else None
        if start <= named < start + size:
            row['proof'] = 'self'
        elif text.startswith('_rjem_') and placer.JEMALLOC.get(short) == named:
            row['proof'] = 'jemalloc'
        elif found and found[0].section_name(found[1]).startswith('.text'):
            plus = add + 4 if what == placer.SECTION and local else 0
            row['proof'] = 'code' if data.slot_equal(image, build, obj, index, plus, named) else ''
            if what == placer.SECTION:
                names = [f[0] for f in obj.functions() if f[1:3] == (owner, plus)]
                row['name'] = tidy(sorted(names[0])[0]) if names else text
        elif found and found[0].section_name(found[1]).startswith(DATA):
            other, own, val, ln, kind2 = found
            try:
                first, last = data.piece(other, own, val, ln, kind2, add if owner else 0)
            except (ValueError, IndexError):
                first, last = val, val + ln
            if owner and other.section_name(own).startswith('.bss'):
                first, last = val, val + ln
            base = s - val + first
            row['proof'] = 'data' if content(image, build, other, own, first, last, base, start, offset,
                                             sec if other is obj else -1) else ''
        yield row


def bind(image, build, starts):
    """(window, field) -> row, the best over every compiled copy with the window's code."""
    sizes, best = {}, {}
    for start in starts:
        sizes.setdefault(image.target.fdes[start]['end'] - start, []).append(start)
    for obj in build.objects:
        for _, sec, offset, size in obj.functions():
            for start in sizes.get(size, ()):
                body, holes = obj.body(sec, offset, size)
                code = image.target.body(start, size)
                if uc.same_code(body, holes, code) and obj.relaxed(sec, offset, body, code):
                    rows = list(fields(image, build, obj, sec, offset, size, start))
                    have = best.get(start)
                    if have is None or sum(bool(r['proof']) for r in rows) > sum(bool(r['proof']) for r in have):
                        best[start] = rows
    return best
