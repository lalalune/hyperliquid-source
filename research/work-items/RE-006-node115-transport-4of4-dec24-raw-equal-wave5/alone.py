"""Placement of calls to the one function that only the placed window refers to, over deep.py of the third storage wave.

  sole   The linker keeps a function only if something refers to it. A function outside the C libraries without a pointer
         to it and without a call, jump or lea to it from outside the window is therefore referred to by the window.
         From these functions the ones that other fields already name are taken away. If one function and one compiled
         symbol without a certain place are left, they belong together. A symbol without a certain place is one that no
         rule places, or, if there is none, one placed only by a heuristic (near, near-ref, sibling).
         Only the window that is placed is left out here. The other rules read a node with every window blinded.

         If several functions and as many symbols are left, ROLES pairs a symbol with the only one that the registry
         labels with its role. The pair that is left at the end follows by elimination.

References and Callees are those of sole.py (second transport wave). The registry also tells which functions belong to
the C libraries, whose assembly refers to functions in other ways.
"""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / name) for name in (
    'RE-009-node115-storage-4of4-dec24-raw-equal-wave3', 'RE-006-node115-transport-4of4-dec24-raw-equal-wave2')]
import deep  # noqa: E402
import sole  # noqa: E402

placer, raw_equal, require = deep.placer, deep.raw_equal, deep.raw_equal.require
HEURISTIC = ('near', 'near-ref', 'sibling')
ROLES = {}  # part of the compiled symbol -> part of the registry label
CALLEES = {}


def callees(target):
    if id(target) not in CALLEES:
        CALLEES[id(target)] = sole.Callees(target)
    return CALLEES[id(target)]


def pair(target, symbols, functions):
    """symbol -> function, or {} if they do not correspond one to one."""
    out, symbols, functions = {}, sorted(set(symbols)), list(functions)
    if len(symbols) != len(functions):
        return {}
    for part, role in ROLES.items():
        named = [s for s in symbols if part in s]
        found = [va for va in functions if role in callees(target).labels.get(va, '')]
        if len(symbols) > 1 and len(named) == len(found) == 1:
            out[named[0]] = found[0]
            symbols.remove(named[0])
            functions.remove(found[0])
    return dict(out, **{symbols[0]: functions[0]}) if len(symbols) == 1 else {}


class Placer(deep.Placer):
    def place(self, obj, sec, offset, size, start):
        rows = super().place(obj, sec, offset, size, start)
        fields = {at - offset: (index, add) for at, (_, index, add) in obj.relocations(sec).items()}
        entered = {r[0]: r[1] in deep.BRANCH and self.entry(obj, *fields[r[0]]) for r in rows}
        for uncertain in (('',), HEURISTIC):
            loose = [r for r in rows if r[3] in uncertain and entered[r[0]]]
            if loose:
                break
        fixed = {r[4] + 4 for r in rows if r not in loose and r[4] is not None}
        left = [va for va in callees(self.node.target).only(start) if va not in fixed]
        for symbol, va in pair(self.node.target, [r[2] for r in loose], left).items():
            for r in loose:
                if r[2] == symbol:
                    r[3:] = ['sole', va - 4, []]  # a branch: S + A is four before the function
        return rows


def verdict(node, row, body):
    """The check of deep.py, after the functions that only this window names were counted again."""
    plain, start = dict(row, fields=[dict(f) for f in row['fields']]), int(row['start'], 16)
    require(start in node.target.fdes, f'{start:#x}: not a function')
    mine = [f for f in plain['fields'] if f['rule'] == 'sole']
    if mine:
        fixed = {f['value'] + 4 for f in row['fields'] if f['rule'] != 'sole'}
        left = [va for va in callees(node.target).only(start) if va not in fixed]
        want = pair(node.target, [f['symbol'] for f in mine], left)
        require(want and all(want[f['symbol']] == f['value'] + 4 for f in mine),
                f'{start:#x}: the functions that only this window names are others')
        for f in mine:
            f['rule'] = 'witness'
    deep.verdict(node, plain, body)


def controls(node, rows, bodies):
    """Corruptions of one bit or one entry; every one must be rejected."""
    i = next(i for i, r in enumerate(rows) if {'sole', 'content'} <= {f['rule'] for f in r['fields']})
    base, body = rows[i], bodies[i]

    def field(row, rule):
        return next(f for f in row['fields'] if f['rule'] == rule)

    def code(row):
        damaged = bytearray.fromhex(row['body'])
        damaged[0] ^= 1
        row['body'] = damaged.hex()

    other = next(f['value'] for r in rows for f in r['fields']
                 if f['rule'] == 'sole' and f['value'] != field(base, 'sole')['value'])
    cases = {'placed value bit': lambda r: field(r, 'content').update(value=field(r, 'content')['value'] ^ 1),
             'callee bit': lambda r: field(r, 'sole').update(value=field(r, 'sole')['value'] ^ 16),
             'callee of another window': lambda r: field(r, 'sole').update(value=other), 'compiled code bit': code,
             'field offset': lambda r: field(r, 'content').update(offset=field(r, 'content')['offset'] ^ 1),
             'field removed': lambda r: r['fields'].remove(field(r, 'content')),
             'rule name': lambda r: field(r, 'content').update(rule=''),
             'window start': lambda r: r.update(start=hex(int(r['start'], 16) ^ 16)),
             'window size': lambda r: r.update(bytes=r['bytes'] - 1)}
    for name, damage in cases.items():
        row = deep.raw_equal.copy.deepcopy(base)
        damage(row)
        raw_equal.reject(name, node, row, body)
    raw_equal.reject('placed.bin bit', node, base, bytes([body[0] ^ 1]) + body[1:])
    unblinded = raw_equal.copy.copy(node)
    unblinded.data, unblinded.seen = node.target.data, {}
    raw_equal.reject('unblinded window', unblinded, base, body)
    require(not callees(node.target).only(0), 'a function outside the C libraries has no reference at all')
    print('with no window left out, every function outside the C libraries has a reference')


raw_equal.placer.Placer, raw_equal.verdict, raw_equal.controls = Placer, verdict, controls
