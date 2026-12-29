#!/usr/bin/env python3
"""Compare the callees of the transport functions in one compiled harness with the callees that #115 has.

  compare.py WORK NAME...   read WORK/objs/NAME.pkl.xz, write WORK/alt/NAME.json

For every function of the harness whose code is that of a counted function of #115: each operand that leaves it for code, and each
code pointer in the data it uses, with the compiled function and whether #115 has the same code there (relocation fields left out,
relaxed instructions as the psABI allows). For every function whose code is that of a destination: its digest.
"""
import csv
import hashlib
import json
import lzma
from pathlib import Path
import pickle
import re
import struct
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ITEMS = HERE.parents[1]
sys.path.insert(0, str(ITEMS / 'RE-012-i3911-transport-compiled-operands'))
import bind  # noqa: E402

placer, uc, data = bind.placer, bind.uc, bind.data
IMAGE = bind.Image()
TARGET = IMAGE.target


def table(name):
    with (HERE.parent / name).open() as f:
        return list(csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE))


class Harness:
    def __init__(self, blobs, library):
        self.build = placer.Build(blobs, library)

    def symbol(self, obj, i):
        """(object, section, value, size, kind, name) of a symbol; an undefined one is looked up in the build."""
        name, kind, sec, value, size = obj.syms[i]
        text = obj.text(name) if name else ''
        if sec:
            return obj, sec, value, size, kind, text
        found = self.build.find(text)
        return (*found[:4], found[4], text) if found else (None, 0, 0, 0, kind, text)

    @staticmethod
    def same(obj, sec, value, size, va):
        """Whether #115 has the code of a compiled function at va."""
        frame = TARGET.fdes.get(va)
        if not frame or frame['end'] - va != size:
            return False
        (body, holes), code = obj.body(sec, value, size), TARGET.body(va, size)
        return uc.same_code(body, holes, code) and obj.relaxed(sec, value, body, code)

    @staticmethod
    def digest(obj, sec, value, size):
        body, holes = obj.body(sec, value, size)
        body = bytearray(body)
        for at, width in holes:
            body[at:at + width] = bytes(len(body[at:at + width]))
        return dict(code=hashlib.sha256(body).hexdigest(), holes=' '.join(f'{at}:{width}' for at, width in holes))

    def fields(self, obj, sec, value, size, va):
        """(offset, symbol, addend, address or import in #115) of the operands that leave the function."""
        code = TARGET.body(va, size)
        for at, (kind, i, addend) in sorted(obj.relocations(sec).items()):
            if not value <= at < value + size or kind not in placer.KINDS:
                continue
            field, symbol = at - value, self.symbol(obj, i)
            to = va + field + struct.unpack_from('<i', code, field)[0] - addend
            if symbol[4] == placer.SECTION and symbol[0] is obj and symbol[1] == sec and va <= to + addend + 4 < va + size:
                continue
            plus = 0
            if IMAGE.where(to) == '.got':
                to = ('import', IMAGE.imports[to]) if to in IMAGE.imports else IMAGE.pointer.get(to)
            elif to in IMAGE.plt:
                to = 'import', IMAGE.plt[to]
            elif kind in (placer.PC32, placer.PLT32):
                plus = addend + 4
                to += plus
            if not (isinstance(to, int) and va <= to < va + size):
                yield field, symbol, plus, to

    def pointers(self, symbol, plus, va, seen, path=''):
        """(path, symbol, addend, address in #115) of every code pointer in used data; pointers to data are followed."""
        obj, sec, value, size, kind, _ = symbol
        if obj is None or not isinstance(va, int) or obj.section_name(sec).startswith('.text') or IMAGE.where(va) not in bind.DATA:
            return
        if (va, path) in seen or len(path) > 40:
            return
        seen.add((va, path))
        first = value + plus
        last = value + size if size and kind != placer.SECTION else len(obj.section(sec))
        for at, (how, i, addend) in sorted(obj.relocations(sec).items()):
            if not first <= at < last or how != placer.ABS64:
                continue
            slot, here = va + at - first, f'{path}[{at - first}]'
            to = ('import', IMAGE.imports[slot]) if slot in IMAGE.imports else IMAGE.pointer.get(slot)
            inner = self.symbol(obj, i)
            if inner[0] is None or inner[0].section_name(inner[1]).startswith('.text'):
                yield here, inner, addend, to
            else:
                yield from self.pointers(inner, addend, to, seen, here)

    def verdict(self, symbol, plus, to):
        obj, sec, value, size, kind, name = symbol
        if isinstance(to, tuple):
            return dict(name=name, size=0, v='import' if obj is None and name == to[1] else 'import differs')
        if obj is None:
            entry = placer.JEMALLOC.get(re.sub(r'^_rjem_(je_)?', '', name))
            return dict(name=name, size=0, v='jemalloc' if entry == to else 'external')
        if kind == placer.SECTION or not size:
            value, plus = value + plus, 0
        found = [] if plus else [f for f in obj.functions() if f[1:3] == (sec, value)]
        if not found:
            return dict(name=name, size=0, v='no entry')
        names, _, _, size = found[0]
        return dict(name=name or sorted(names)[0], size=size, v='same' if self.same(obj, sec, value, size, to) else 'other',
                    **self.digest(obj, sec, value, size))


def compare(blobs, library, callers, wanted):
    harness, out, sizes = Harness(blobs, library), {}, {}
    for va in wanted:
        sizes.setdefault(TARGET.fdes[va]['end'] - va, []).append(va)

    def add(key, row):
        if row not in out.setdefault(key, []):
            out[key].append(row)

    for obj in harness.build.objects:
        for names, sec, value, size in obj.functions():
            for va in sizes.get(size, ()):
                if not harness.same(obj, sec, value, size, va):
                    continue
                own = sorted(names)[0]
                add(f'{va:#x}+code', dict(name=own, own=own, size=size, dest=va, v='window', **harness.digest(obj, sec, value, size)))
                for field, symbol, plus, to in harness.fields(obj, sec, value, size, va) if va in callers else ():
                    code = isinstance(to, tuple) or IMAGE.where(to or 0) == '.text'
                    for path, s, p, a in [('', symbol, plus, to)] if code else harness.pointers(symbol, plus, to, set()):
                        row = dict(name=s[5], size=0, v='no pointer') if a is None else harness.verdict(s, p, a)
                        add(f'{va:#x}+{field}{path}', dict(row, own=own, dest=a[1] if isinstance(a, tuple) else a))
    return out


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    work, library = Path(sys.argv[1]).resolve(), placer.library()
    callers = {int(r['start'], 16) for r in table('functions.tsv')}
    wanted = callers | {int(r['destination'], 16) for r in table('destinations.tsv')}
    (work / 'alt').mkdir(exist_ok=True)
    for name in sys.argv[2:]:
        objects = pickle.loads(lzma.decompress((work / 'objs' / f'{name}.pkl.xz').read_bytes()))
        rows = compare([b for _, b in objects], library, callers, wanted)
        (work / 'alt' / f'{name}.json').write_text(json.dumps(rows), encoding="utf-8")
        print(name, len(objects), 'objects,', len(rows), 'rows', flush=True)


if __name__ == '__main__':
    main()
