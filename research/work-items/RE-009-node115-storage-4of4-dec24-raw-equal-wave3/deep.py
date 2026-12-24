"""Placement rules added to rules.py of the second storage wave. All read only code outside the measured windows.

  forms       units of one program can compile a function differently. The candidates of a symbol are the #115 functions
              with the code of any compiled form of it.
  content     of several #115 functions with the code of a symbol, those stay whose own direct calls and jumps go to
              functions with the code of the compiled callees. A measured candidate cannot be read and stays.
  unanimous   every unmeasured #115 function with the code of a compiled function that uses the symbol names the same
              address with that field. Calls of a function to itself do not count. The record lists the places read.
  sibling     where they disagree, the nearest of those places decides (heuristic; the rule of sole.py, transport wave 2)

Allocator entry points of the zero-dependency shim (_rjem_*) are the jemalloc functions of the same name.
"""
from collections import defaultdict
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / 'RE-006-node115-transport-4of4-dec24-raw-equal-wave1'),
                str(HERE.parent / 'RE-009-node115-storage-4of4-dec24-raw-equal-wave2')]
import placer  # noqa: E402
import raw_equal  # noqa: E402
import rules  # noqa: E402

LLVM = re.compile(r'\.llvm\.\d+$')
BRANCH = (placer.PC32, placer.PLT32)


class Placer(rules.Placer):
    def __init__(self, node, build):
        self.deep, self.users, self.forms = {}, None, defaultdict(list)
        for obj in build.objects:
            for index, (name, kind, sec, value, size) in enumerate(obj.syms):
                if kind == placer.FUNC and name and 0 < sec < len(obj.sh):
                    self.forms[self.key(obj, index)].append((obj.text(name), obj, sec, value, size, kind))
        super().__init__(node, build)

    def addresses(self, symbol):
        name, obj, sec, value, size, kind = symbol
        if name.startswith('_rjem_') and name[6:] in placer.JEMALLOC:
            return [placer.JEMALLOC[name[6:]]]
        if obj is None or kind != placer.FUNC:
            return super().addresses(symbol)
        forms = self.forms.get(LLVM.sub('', name)) or [symbol]
        return sorted({va for form in forms for va in self.form(form)})

    def form(self, symbol):
        _, obj, sec, value, size, _ = symbol
        found = super().addresses(symbol)
        if len(found) < 2:
            return found
        key = id(obj), sec, value
        if key not in self.deep:
            self.deep[key] = found  # for functions that reach themselves
            self.deep[key] = [va for va in found if self.node.is_measured(va)
                              or self.calls_agree(obj, sec, value, size, va)] or found
        return self.deep[key]

    def entry(self, obj, index, add):
        """The compiled function that a branch enters, also when the field names its section and offset."""
        symbol = self.symbol(obj, index)
        _, owner, sec, value, _, kind = symbol
        if kind == placer.SECTION and owner.section_name(sec).startswith('.text'):
            return next(((names[0], owner, s, o, n, placer.FUNC) for names, s, o, n in owner.functions()
                         if (s, o) == (sec, value + add + 4)), None)
        return symbol if kind == placer.FUNC and add == -4 else None

    def calls_agree(self, obj, sec, value, size, va):
        code = self.node.target.body(va, size)
        for at, (kind, index, add) in obj.relocations(sec).items():
            inside = at - value
            if not 0 <= inside < size or kind not in BRANCH or code[inside - 1] not in (0xe8, 0xe9):
                continue
            callee = self.entry(obj, index, add)
            if callee is None:
                continue
            to = va + inside + self.node.displacement(va + inside) + 4
            want = [va] if callee[1:4] == (obj, sec, value) else self.addresses(callee)
            if want and to not in want:
                return False
        return True

    def named(self, key, kind, add):
        """{place: S + A} of the field in every unmeasured #115 function that has the code of a user of the symbol."""
        if self.users is None:
            self.users = defaultdict(list)
            for obj in self.build.objects:
                for names, sec, offset, size in obj.functions():
                    for at, (how, index, plus) in obj.relocations(sec).items():
                        if size >= 24 and offset <= at < offset + size and how in placer.KINDS and \
                                (self.entry(obj, index, plus) or (None,) * 4)[1:4] != (obj, sec, offset):
                            self.users[self.key(obj, index), how, plus].append((names[0], obj, sec, offset, size, at))
        out = {}
        for name, obj, sec, offset, size, at in self.users[key, kind, add]:
            for va in self.addresses((name, obj, sec, offset, size, placer.FUNC)):
                if not self.node.is_measured(va):
                    place = va + at - offset
                    out[place] = place + self.node.displacement(place)
        return out

    def place(self, obj, sec, offset, size, start):
        rows = super().place(obj, sec, offset, size, start)
        fields = {at - offset: (index, add) for at, (_, index, add) in obj.relocations(sec).items()}
        for row in rows:
            if row[3] in ('near', 'near-ref', ''):
                index, add = fields[row[0]]
                named = self.named(self.key(obj, index), row[1], add)
                values = set(named.values())
                if len(values) == 1 and (not row[5] or values <= set(row[5])):
                    row[3:] = ['unanimous', *values, sorted(named)]
                else:
                    near = [(abs(p - start), p) for p, v in named.items() if v in row[5]]
                    if near:
                        row[3:] = ['sibling', named[min(near)[1]], [min(near)[1]]]
        return rows


def verdict(node, row, body, check=raw_equal.verdict):
    """The check of raw_equal.py, after every place of a unanimous or sibling field was read again."""
    plain = dict(row, fields=[dict(f) for f in row['fields']])
    for f in plain['fields']:
        if f['rule'] in ('unanimous', 'sibling'):
            where = f"{row['start']}+{f['offset']:#x}"
            placer.uc.require(f['copies'] and not any(node.is_measured(p) for p in f['copies']),
                              f'{where}: no place outside the windows')
            placer.uc.require({p + node.displacement(p) for p in f['copies']} == {f['value']},
                              f'{where}: the places name something else')
            f['rule'], f['copies'] = 'witness', []
    check(node, plain, body)
