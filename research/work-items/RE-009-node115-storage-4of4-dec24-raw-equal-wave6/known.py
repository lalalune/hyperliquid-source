"""Two placement rules over ranges.py of the seventh transport wave. They read only code outside the measured windows.

  known  KNOWN pairs the symbol of a stand-in with the one function of #115 that another packet identified in words. A
         call gets the function, a load from the GOT its slot. The packets are listed in the README.
  sole   the rule of alone.py (fifth transport wave), applied again after `known`: the functions that nothing but the
         placed window refers to belong to the compiled symbols that are still open. ROLES pairs a symbol with the only
         one of these functions whose registry label names its role; the pair left at the end follows by elimination.
"""
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-006-node115-transport-4of4-dec24-raw-equal-wave7'))
import ranges  # noqa: E402

alone, deep, placer, raw_equal, require = ranges.alone, ranges.deep, ranges.placer, ranges.raw_equal, ranges.require
KNOWN = {}  # pattern of the compiled symbol -> function
CRATE = re.compile(r'(Cs|B)[0-9A-Za-z]*_(?=[\dA-Z]|$)')
legacy = raw_equal.plain


def plain(name):
    """Symbol without the crate hashes of either mangling; they depend on the checkout path."""
    return CRATE.sub(r'\1_', legacy(name)) if name.startswith(('_R', '.text._R')) else legacy(name)


def value(node, symbol, kind):
    """S + A of the function that KNOWN gives for a symbol, or None."""
    found = {va for pattern, va in KNOWN.items() if re.search(pattern, symbol)}
    if len(found) != 1:
        return None
    va, = found
    if kind in deep.BRANCH:
        return va - 4
    slots = node.slots.get(va, ())
    return slots[0] - 4 if len(slots) == 1 else None


def callees(target):
    """callees() of alone.py; the labels of research/byte-windows.json are added to those of its shards."""
    out = alone.callees(target)
    if not getattr(out, 'complete', False):
        for window in json.loads((placer.ROOT / 'research/byte-windows.json').read_text())['windows']:
            if window.get('target') == 'node115':
                out.labels.setdefault(window['start'], window['label'].lower())
        out.complete = True
    return out


class Placer(ranges.Placer):
    def place(self, obj, sec, offset, size, start):
        rows = super().place(obj, sec, offset, size, start)
        for row in rows:
            if not row[3] and value(self.node, row[2], row[1]) is not None:
                row[3:] = ['known', value(self.node, row[2], row[1]), []]
        loose = [r for r in rows if not r[3] and r[1] in deep.BRANCH]
        fixed = {r[4] + 4 for r in rows if r[4] is not None}
        left = [va for va in callees(self.node.target).only(start) if va not in fixed] if loose else []
        found = alone.pair(self.node.target, [r[2] for r in loose], left)
        for row in loose:
            if row[2] in found:
                row[3:] = ['sole', found[row[2]] - 4, []]
        return rows


def verdict(node, row, body):
    """The checks of ranges.py, after the known functions were looked up again."""
    callees(node.target)
    fields = [dict(f) for f in row['fields']]
    for f in fields:
        if f['rule'] == 'known':
            require(value(node, f['symbol'], f['kind']) == f['value'],
                    f"{row['start']}+{f['offset']:#x}: value is not the function of KNOWN")
            f['rule'] = 'witness'
    ranges.verdict(node, dict(row, fields=fields), body)


def controls(node, rows, bodies):
    """The controls of ranges.py, and for each rule of this file a wrong function."""
    inherited(node, rows, bodies)

    def swap(row, rule, where):
        first, *rest = [f for f in row['fields'] if f['rule'] == rule and where(f)]
        second = next(f for f in rest if f['symbol'] != first['symbol'])
        first['value'], second['value'] = second['value'], first['value']

    def bit(row, rule):
        next(f for f in row['fields'] if f['rule'] == rule)['value'] ^= 16

    for rule in ('known', 'sole'):
        for name, damage in (('callees swapped', lambda r: swap(r, rule, lambda f: f['kind'] in deep.BRANCH)),
                             ('callee bit', lambda r: bit(r, rule))):
            i = next(i for i, r in enumerate(rows) if len(
                {f['symbol'] for f in r['fields'] if f['rule'] == rule and f['kind'] in deep.BRANCH}) > 1)
            row = raw_equal.copy.deepcopy(rows[i])
            damage(row)
            raw_equal.reject(f'{rule}: {name}', node, row, bodies[i])


inherited = ranges.controls
raw_equal.placer.Placer, raw_equal.verdict, raw_equal.controls, raw_equal.plain = Placer, verdict, controls, plain
