"""Pairing of several functions that only one window names, by the locked instructions they contain.

alone.py of the fifth transport wave finds the functions that only the placed window refers to, and the compiled symbols
without a certain place. Here they are paired by marks:
  mark   the operation and structure offset of a locked instruction, as in `lock dec [reg + 0x1c8]`, in a function or in
         one that it calls or jumps to directly. In a Tokio channel the drop of a sender decrements the sender count and
         the drop of a receiver sets the closed bit, each at its own offset.
A symbol and a function are a pair if the compiled function and only this one of the open compiled functions has a mark
that this function and only this one of the open #115 functions has too, and no mark leads to a second pair. The pair
that is left at the end follows by elimination. The record keeps the marks of each pair.
"""
from pathlib import Path
import re
import sys

from capstone import CS_ARCH_X86, CS_MODE_64, Cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-006-node115-transport-4of4-dec24-raw-equal-wave5'))
import alone  # noqa: E402

deep, placer, raw_equal, require = alone.deep, alone.placer, alone.raw_equal, alone.require
ENGINE = Cs(CS_ARCH_X86, CS_MODE_64)
OFFSET = re.compile(r'\[r\w+ \+ (0x[0-9a-f]+)\]')


def read(code, base):
    """Marks of the code, and the places and targets of its direct calls and jumps out of it."""
    marks, out = set(), []
    for i in ENGINE.disasm(bytes(code), base):
        at = OFFSET.search(i.op_str)
        if i.mnemonic.startswith('lock ') and at:
            marks.add(f'{i.mnemonic[5:]} {at[1]}')
        elif i.bytes[0] in (0xe8, 0xe9):
            out.append((i.address + 1, int(i.op_str, 16)))
    return marks, out


def native(target, va):
    """Marks of a #115 function and of the functions it enters directly."""
    marks, out = read(target.body(va, target.fdes[va]['end'] - va), va)
    for _, to in out:
        if to in target.fdes and to != va:
            marks |= read(target.body(to, target.fdes[to]['end'] - to), to)[0]
    return marks


def pairs(have, want):
    """{symbol: (function, marks)} from {symbol: marks} and {function: marks}; {} if one stays open."""
    out = {}
    if len(have) != len(want) or not have:
        return {}
    for symbol, marks in have.items():
        own = marks - set().union(*(m for s, m in have.items() if s != symbol))
        named = {}
        for mark in own:
            found = [va for va, m in want.items() if mark in m]
            if len(found) == 1:
                named.setdefault(found[0], []).append(mark)
        if len(named) > 1:
            return {}
        for va, shared in named.items():
            out[symbol] = va, sorted(shared)
    if len({va for va, _ in out.values()}) != len(out):
        return {}
    rest, free = [s for s in have if s not in out], [va for va in want if va not in {v for v, _ in out.values()}]
    if len(rest) == 1:
        out[rest[0]] = free[0], []
    return out if len(out) == len(have) else {}


class Placer(alone.Placer):
    def compiled(self, symbol):
        """Marks of a compiled function and of the functions it enters directly."""
        _, obj, sec, value, size, _ = symbol
        marks, _ = read(obj.body(sec, value, size)[0], 0)
        code = obj.body(sec, value, size)[0]
        for at, (_, index, add) in obj.relocations(sec).items():
            if value < at < value + size and code[at - value - 1] in (0xe8, 0xe9):
                callee = self.entry(obj, index, add)
                if callee and callee[1] is not None and callee[1:4] != (obj, sec, value):
                    marks |= read(callee[1].body(*callee[2:5])[0], 0)[0]
        return marks

    def place(self, obj, sec, offset, size, start):
        rows = super().place(obj, sec, offset, size, start)
        fields = {at - offset: (index, add) for at, (_, index, add) in obj.relocations(sec).items()}
        entered = {r[0]: self.entry(obj, *fields[r[0]]) for r in rows if r[1] in deep.BRANCH}
        loose = [r for r in rows if not r[3] and entered.get(r[0])]
        fixed = {r[4] + 4 for r in rows if r[4] is not None}
        left = [va for va in alone.callees(self.node.target).only(start) if va not in fixed]
        found = pairs({r[2]: self.compiled(entered[r[0]]) for r in loose},
                      {va: native(self.node.target, va) for va in left})
        for r in loose:
            if r[2] in found:
                va, marks = found[r[2]]
                r[3:] = ['mark', va - 4, marks]
        return rows


def verdict(node, row, body):
    """The check of deep.py, after the marks in #115 were read again."""
    plain, start = dict(row, fields=[dict(f) for f in row['fields']]), int(row['start'], 16)
    require(start in node.target.fdes, f'{start:#x}: not a function')
    mine = {f['symbol']: f for f in plain['fields'] if f['rule'] == 'mark'}
    fixed = {f['value'] + 4 for f in row['fields'] if f['rule'] != 'mark'}
    want = {va: native(node.target, va) for va in alone.callees(node.target).only(start) if va not in fixed}
    require(mine and {f['value'] + 4 for f in mine.values()} == set(want) and len(mine) == len(want),
            f'{start:#x}: the functions that only this window names are others')
    require(sum(not f['copies'] for f in mine.values()) <= 1, f'{start:#x}: more than one pair without a mark')
    for f in plain['fields']:
        if f['rule'] == 'mark':
            for mark in f['copies']:
                require([va for va, marks in want.items() if mark in marks] == [f['value'] + 4],
                        f"{start:#x}+{f['offset']:#x}: another function has the mark {mark}")
            f['rule'], f['copies'] = 'witness', []
    deep.verdict(node, plain, body)


def controls(node, rows, bodies):
    """Corruptions of one bit or one entry; every one must be rejected."""
    base, body = rows[0], bodies[0]

    def field(row, rule):
        return next(f for f in row['fields'] if f['rule'] == rule and (rule != 'mark' or f['copies']))

    def swap(row):
        first = field(row, 'mark')
        second = next(f for f in row['fields'] if f['rule'] == 'mark' and f['value'] != first['value'])
        first['value'], second['value'] = second['value'], first['value']

    def code(row):
        damaged = bytearray.fromhex(row['body'])
        damaged[0] ^= 1
        row['body'] = damaged.hex()

    cases = {'placed value bit': lambda r: field(r, 'content').update(value=field(r, 'content')['value'] ^ 1),
             'callee bit': lambda r: field(r, 'mark').update(value=field(r, 'mark')['value'] ^ 16),
             'callees swapped': swap, 'mark offset': lambda r: field(r, 'mark').update(copies=['dec 0x1c9']),
             'compiled code bit': code,
             'field offset': lambda r: field(r, 'content').update(offset=field(r, 'content')['offset'] ^ 1),
             'field removed': lambda r: r['fields'].remove(field(r, 'content')),
             'rule name': lambda r: field(r, 'content').update(rule=''),
             'window start': lambda r: r.update(start=hex(int(r['start'], 16) ^ 16)),
             'window size': lambda r: r.update(bytes=r['bytes'] - 1)}
    for name, damage in cases.items():
        row = raw_equal.copy.deepcopy(base)
        damage(row)
        raw_equal.reject(name, node, row, body)
    raw_equal.reject('placed.bin bit', node, base, bytes([body[0] ^ 1]) + body[1:])
    unblinded = raw_equal.copy.copy(node)
    unblinded.data, unblinded.seen = node.target.data, {}
    raw_equal.reject('unblinded window', unblinded, base, body)


raw_equal.placer.Placer, raw_equal.verdict, raw_equal.controls = Placer, verdict, controls
