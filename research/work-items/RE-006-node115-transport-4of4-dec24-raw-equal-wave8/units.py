"""Four placement rules over known.py of the sixth storage wave. They read only what lies outside the measured windows.

  run     The linker keeps the constants of an object in their order. The next constants of the compiled object are
          joined to the wanted one. #115 may lack some of them; the text that leaves out the fewest, then the longest,
          is taken if it is longer than SHORT and occurs once. This places constants of one byte.
  piece   Every constant that is used has an address that code or a pointer names. A copy of a short constant is a
          candidate if other code names it, or if it fills exactly the gap up to the next named address and is not the
          end of a longer constant whose length is loaded beside its address. The distance of a named copy is that of
          its nearest reference, the distance of a gap that of the nearest reference to its surroundings (SPAN of
          ranges.py). The nearest candidate is taken.
  follow  A function that only forwards to another one has the code of every other forwarder. Of the copies, only those
          are kept that lead to a function with the code of the compiled destination, and the nearest is taken.
  stated  STATED pairs a compiled function with the function of #115 that another packet identified, for the windows it
          names. It replaces only guesses, never content or witness. If one symbol without a certain place is left then,
          the rule sole of alone.py is applied again.
"""
from itertools import combinations
from pathlib import Path
import re
import struct
import sys

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-009-node115-storage-4of4-dec24-raw-equal-wave6'))
import known  # noqa: E402

ranges, deep, placer, raw_equal, require = known.ranges, known.deep, known.placer, known.raw_equal, known.require
NUMBERED = re.compile(r'anon\.([0-9a-f]+)\.(\d+)(\.llvm\.\d+)?$')
STATED = []  # (part of the compiled symbol, function of #115, windows, must the compiled function have its size?)
SHORT = 16  # bytes of a constant placed by piece; run needs more
FORWARDER = 32  # bytes
AFTER = 6  # constants joined by run
NEAR = 40  # bytes of code on both sides of an address in which its length is looked for
EXACT = ('content', 'witness', 'named')
GUESS = ('near', 'near-ref', 'unanimous', 'sibling')
COPIES, STARTS = {}, {}


def nearest(values, goal):
    return min(values, key=lambda v: (abs(v - goal), v))


def rodata(node):
    s = node.target.secs['.rodata']
    return s['address'], node.data[s['offset']:s['offset'] + s['size']]


def stated(node, symbol, kind, start, size=None):
    """S + A of the function that STATED gives for a symbol in this window; size is that of the compiled function."""
    found = {(exact, va) for part, va, windows, exact in STATED if part in symbol and start in windows}
    if size is not None:  # an entry with the size of the compiled function goes before one that has only its name
        same = {(e, va) for e, va in found if e and size == node.target.fdes[va]['end'] - va}
        found = same or {(e, va) for e, va in found if not e}
    found = {va for _, va in found}
    out = set()
    for va in found:
        slots = node.slots.get(va, ())
        if kind in deep.BRANCH:
            out.add(va - 4)
        elif len(slots) == 1:
            out.add(slots[0] - 4)
    return out


def slot(node, at):
    """The function whose address a slot of the GOT holds, or None."""
    return next((va for va, slots in node.slots.items() if at in slots), None)


def leads(node, va):
    """Destination of the only branch out of a short function, or None."""
    size = node.target.fdes[va]['end'] - va
    if size > FORWARDER:
        return None
    out = []
    for i in ranges.ENGINE.disasm(bytes(node.target.body(va, size)), va):
        if i.group(1) | i.group(2):  # a call or a jump, also through a slot of the GOT
            to = i.operands[0]
            out.append(to.imm if to.type == 2 else slot(node, i.address + i.size + to.mem.disp)
                       if to.type == 3 and b'rip' in i.op_str.encode() else None)
    return out[0] if len(out) == 1 and out[0] in node.target.fdes and out[0] != va else None


def forwarders(node, va):
    """Functions with the code of the forwarder at va that lead to a function with the code of its destination."""
    if va not in COPIES:
        goals = set(ranges.twins(node, leads(node, va)))
        COPIES[va] = sorted(to for to in ranges.twins(node, va) if leads(node, to) in goals)
    return COPIES[va]


def starts(node):
    """Every address that unmeasured code or a pointer names, in order; the pointers by their value."""
    if id(node) not in STARTS:
        pointers = {}
        for at, va in node.pointer.items():
            pointers.setdefault(va, []).append(at)
        STARTS[id(node)] = np.unique(np.concatenate(
            [ranges.index(node)[0], np.array(sorted(pointers), np.int64)])), pointers
    return STARTS[id(node)]


def places(node, low, high):
    """Places of the references of unmeasured code to addresses from low up to high."""
    to, where = ranges.index(node)
    a, b = np.searchsorted(to, (low, high))
    return where[a:b]


def loads(node, va, size):
    """Is this length loaded beside the address, or does it follow the address in a table?"""
    text, word = node.text, struct.pack('<I', size)
    for place in places(node, va, va + 1):
        at = int(place) - text['address'] + text['offset']
        if word in node.data[at + 4:at + NEAR] + bytes(4) + node.data[at - NEAR:at] or \
                size < 128 and bytes([0x6a, size]) in node.data[at + 4:at + NEAR]:
            return True
    table = node.target.secs['.data.rel.ro']
    return any(node.data[at + 8 - table['address'] + table['offset']:][:8] == struct.pack('<Q', size)
               for at in starts(node)[1].get(va, ()))


def pieces(node, raw, start):
    """[(distance to the window, address)] of the candidates of the rule piece, nearest first."""
    base, blob = rodata(node)
    named, out, at = starts(node)[0], [], blob.find(raw)
    while at >= 0:
        va, end = base + at, base + at + len(raw)
        at = blob.find(raw, at + 1)
        i = int(np.searchsorted(named, va))
        if named[i] == va:
            near = places(node, va, va + 1)
        elif named[i] == end and not loads(node, int(named[i - 1]), end - int(named[i - 1])):
            near = places(node, va - ranges.SPAN, end + ranges.SPAN)
        else:
            continue
        if len(near):
            out.append((int(np.abs(near - start).min()), va))
    return sorted(out)


class Placer(known.Placer):
    def forwarded(self, obj, number, add):
        """Copies of a compiled forwarder, by its compiled destination."""
        entry = self.entry(obj, number, add)
        if not entry or entry[1] is None or not 0 < entry[4] <= FORWARDER:
            return []
        _, owner, sec, value, size = entry[:5]
        out = [r for at, r in owner.relocations(sec).items() if value <= at < value + size]
        goal = self.entry(owner, *out[0][1:]) if len(out) == 1 else None
        if not goal or goal[1] is None:
            return []
        goals = set(self.addresses(goal))
        return sorted(va for va in self.addresses(entry) if leads(self.node, va) in goals)

    def run(self, name):
        """(joined text, offset in it) of a numbered constant and its neighbours; the text occurs once in #115."""
        unit, number, _ = NUMBERED.search(name).groups()
        near = {}
        for text, (owner, sec, value, size, kind) in self.build.names.items():
            other = NUMBERED.search(text)
            if other and other[1] == unit and kind != placer.FUNC and not owner.relocations(sec) and \
                    owner.section_name(sec).startswith('.rodata.') and value == 0:
                near[int(other[2])] = bytes(owner.section(sec))
                here = owner
        if int(number) not in near:
            return None
        for sec in range(1, len(here.sh)):
            other = NUMBERED.search(here.section_name(sec))
            if other and other[1] == unit and here.section_name(sec).startswith('.rodata.') and \
                    not here.relocations(sec):
                near.setdefault(int(other[2]), bytes(here.section(sec)))
        blob, after = rodata(self.node)[1], sorted(i for i in near if i > int(number))[:AFTER]
        found = []
        for n in range(1, len(after) + 1):
            for some in combinations(range(len(after)), n):
                text = near[int(number)] + b''.join(near[after[i]] for i in some)
                if len(text) > SHORT and text in blob:
                    found.append((some[-1] + 1 - n, -len(text), text))  # constants left out, length
        return (min(found)[2], 0) if found and blob.count(min(found)[2]) == 1 else None

    def place(self, obj, sec, offset, size, start):
        rows = super().place(obj, sec, offset, size, start)
        fields = {at - offset: (index, add) for at, (_, index, add) in obj.relocations(sec).items()}
        for row in rows:
            number, add = fields[row[0]]
            _, owner, home, value, length, _ = self.symbol(obj, number)
            entered = self.entry(obj, number, add) if row[1] in deep.BRANCH else None
            length = entered[4] if entered else length
            known_one = stated(self.node, row[2], row[1], start, length) if row[3] not in EXACT else ()
            if len(known_one) == 1:
                row[3:] = ['stated', *known_one, []]
            elif row[1] == placer.PC32 and row[3] == 'near-ref' and NUMBERED.search(row[2]) and add == -4:
                found = self.run(row[2])
                if found:
                    base, blob = rodata(self.node)
                    row[3:] = ['run', base + blob.find(found[0]) + found[1] - 4, [found[0].hex(), found[1]]]
            elif row[1] == placer.PC32 and row[3] == 'range' and value == 0 and add == -4 and \
                    owner.section_name(home).startswith('.rodata') and len(owner.section(home)) <= SHORT:
                raw = bytes(owner.section(home))
                found = pieces(self.node, raw, start)
                if found:
                    row[3:] = ['piece', found[0][1] - 4, [raw.hex()] + [va - 4 for _, va in found]]
            elif row[1] in deep.BRANCH and row[3] in GUESS:
                found = self.forwarded(obj, number, add)
                if found:
                    row[3:] = ['follow', nearest([va - 4 for va in found], start), [va - 4 for va in found]]
        left = {r[2] for r in rows if r[3] in GUESS + ('', 'sole') and r[1] in deep.BRANCH}
        if any(r[3] == 'stated' for r in rows) and len(left) == 1:
            named = {r[4] + 4 for r in rows if r[4] is not None and r[2] not in left}
            only = [va for va in known.callees(self.node.target).only(start) if va not in named]
            for r in rows:
                if r[2] in left and len(only) == 1:
                    r[3:] = ['sole', only[0] - 4, []]
        return rows


def verdict(node, row, body):
    """The checks of known.py, after the choices of the four rules were made again."""
    start, fields = int(row['start'], 16), [dict(f) for f in row['fields']]
    base, blob = rodata(node)
    for f in fields:
        copies, where = f['copies'], f"{start:#x}+{f['offset']:#x}"
        if f['rule'] == 'stated':
            require(f['value'] in stated(node, f['symbol'], f['kind'], start), f'{where}: not a function of STATED')
            want = f['value']
        elif f['rule'] == 'run':
            text = bytes.fromhex(copies[0])
            require(blob.count(text) == 1, f'{where}: the run does not occur once')
            want = base + blob.find(text) + copies[1] - 4
        elif f['rule'] == 'piece':
            found = pieces(node, bytes.fromhex(copies[0]), start)
            require([va - 4 for _, va in found] == copies[1:], f'{where}: other candidates')
            want = found[0][1] - 4
        elif f['rule'] == 'follow':
            require(f['value'] in copies and leads(node, f['value'] + 4) and
                    [va - 4 for va in forwarders(node, f['value'] + 4)] == copies, f'{where}: other forwarders')
            want = nearest(copies, start)
        else:
            continue
        require(want == f['value'], f'{where}: value is not the choice of rule {f["rule"]}')
        f['rule'], f['copies'] = 'witness', []
    inherited_verdict(node, dict(row, fields=fields), body)


def controls(node, rows, bodies):
    """The controls of ranges.py, and for each rule of this file a wrong value and a wrong reason."""
    known.inherited(node, rows, bodies)

    def bit(f):
        f['value'] ^= 16

    def reason(f):
        if f['rule'] == 'run':
            f['copies'][1] += 1
        elif f['rule'] == 'stated':
            f['symbol'] = 'another function'
        else:
            f['copies'].pop()

    def other(f):
        f['value'] = next(v for v in f['copies'][1:] + f['copies'][:1] if v != f['value'])

    for rule in ('stated', 'run', 'piece', 'follow'):
        cases = [('value bit', bit), ('reason', reason)] + [('second candidate', other)] * (rule in ('piece', 'follow'))
        i, j = next((i, j) for i, r in enumerate(rows) for j, f in enumerate(r['fields'])
                    if f['rule'] == rule and len(f['copies']) >= {'piece': 3, 'follow': 2}.get(rule, 0))
        for name, damage in cases:
            row = raw_equal.copy.deepcopy(rows[i])
            damage(row['fields'][j])
            raw_equal.reject(f'{rule}: {name}', node, row, bodies[i])


inherited_verdict = known.verdict
raw_equal.placer.Placer, raw_equal.verdict, raw_equal.controls = Placer, verdict, controls
