"""Three placement rules over marks.py of the sixth transport wave. All read only code outside the measured windows.

  named   names.json lists functions of #115 for which other packets registered the Rust symbol of a compiled branch
          target (compared without its hash). The candidates are the functions with the code of a compiled form of the
          symbol or of a listed function. The nearest is taken: one copy per codegen unit, as in the rule near. Only
          symbols that spell out their type are looked up. INPUTS are listed functions whose identity another packet
          gives in words instead of a symbol.
  range   The linker keeps the constants of an object together. Of equal copies of a constant that only its own unit
          names, the copy is taken whose surroundings (SPAN bytes on both sides) are named by the code nearest to the
          window. near-ref looks only at references to the copy itself; if all its users are measured there are none.
  beside  The other constants of that unit in the same section: the copy nearest to the one placed by range.

named, range and beside are heuristics about the link order. Only the final comparison shows that a choice is right.
"""
from collections import defaultdict
import json
from pathlib import Path
import re
import sys

import numpy as np
from capstone import CS_ARCH_X86, CS_MODE_64, Cs

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / 'RE-006-node115-transport-4of4-dec24-raw-equal-wave6'))
import marks  # noqa: E402

alone, deep, placer, raw_equal, require = marks.alone, marks.deep, marks.placer, marks.raw_equal, marks.require
ENGINE = Cs(CS_ARCH_X86, CS_MODE_64)
ENGINE.detail = True
MANGLED = re.compile(r'_ZN[\w.$]+?17h[0-9a-f]{16}E')
CONCRETE = re.compile(r'drop_in_place\$LT\$|do_reserve_and_handle|PollEvented\$LT\$E')  # these name their type
LOCAL = re.compile(r'(\.rodata|\.data\.rel\.ro)\.\.Lanon\.([0-9a-f]+)\.\d+$')  # a constant that only its own unit names
HASH = re.compile(r'17h[0-9a-f]{16}E.*')
SPAN = 128
FORMS, INDEX = {}, {}
LIMIT = 5000  # copies of a constant


def registered_names(wanted):
    """{symbol without hash: registered starts} of the wanted symbols, from the registry."""
    found = defaultdict(set)
    for path in [ROOT / 'research/byte-windows.json', *sorted((ROOT / 'research/byte-windows').glob('*.json'))]:
        for window in json.loads(path.read_text()).get('windows', ()):
            for name in MANGLED.findall(window.get('label') or ''):
                if HASH.sub('', name) in wanted:
                    found[HASH.sub('', name)].add(window['start'])
    return {name: [hex(va) for va in sorted(starts)] for name, starts in sorted(found.items())}


def twins(node, va):
    """Functions with the code of the one at va; branches out of it and rip-relative operands are not compared."""
    if va not in FORMS:
        size = node.target.fdes[va]['end'] - va
        code, fields = bytes(node.target.body(va, size)), []
        for i in ENGINE.disasm(code, va):
            at = i.address - va
            if i.disp_offset and b'rip' in i.op_str.encode():
                fields.append((at + i.disp_offset, 4))
            elif i.imm_offset and i.imm_size == 4 and i.group(7) | i.group(2) and \
                    not va <= i.operands[0].imm < va + size:
                fields.append((at + i.imm_offset, 4))
        FORMS[va] = [to for to in node.by_head[0].get((size, b''), ())
                     if placer.uc.same_code(code, fields, bytes(node.target.body(to, size)))]
    return FORMS[va]


def index(node):
    """(address, place) of every rip-relative reference from unmeasured code to the data sections, by address."""
    if id(node) not in INDEX:
        last = node.target.secs['.data.rel.ro']
        spans = [(s['address'], s['address'] + s['size']) for s in (node.target.secs['.rodata'], last)]
        to, places = [], []
        for shift in range(4):
            n = (node.text['size'] - shift) // 4
            at = node.text['address'] + shift + 4 * np.arange(n, dtype=np.int64)
            goal = at + 4 + np.frombuffer(node.data, '<i4', n, node.text['offset'] + shift)
            for a, b in spans:
                keep = np.nonzero((goal >= a) & (goal < b))[0]
                to.append(goal[keep])
                places.append(at[keep])
        to, places = np.concatenate(to), np.concatenate(places)
        starts, ends = (np.array(x, np.int64) for x in zip(*node.measured))
        i = np.searchsorted(starts, places, 'right') - 1
        free = (i < 0) | (places >= ends[i])
        # an operand of an instruction: the byte before a rip-relative displacement is a ModRM byte with mod 0, rm 5
        text = np.frombuffer(node.data, 'u1')
        free &= text[node.text['offset'] - node.text['address'] + places - 1] & 0xc7 == 5
        order = np.argsort(to[free], kind='stable')
        INDEX[id(node)] = to[free][order], places[free][order]
    return INDEX[id(node)]


class Placer(marks.Placer):
    NAMES = {}  # symbol without hash -> registered functions (names.json)
    INPUTS = {}  # part of the compiled symbol -> functions that other packets identified

    def registered(self, name):
        for part, starts in self.INPUTS.items():
            if part in name:
                return sorted({to for va in starts for to in twins(self.node, va)})
        key = HASH.sub('', deep.LLVM.sub('', name))
        if key == name or not CONCRETE.search(key):
            return []
        return sorted({to for va in self.NAMES.get(key, ()) for to in twins(self.node, int(va, 16))})

    def copies(self, obj, index, add):
        """Every copy (S + A) of a constant without pointers, which placer.py stops listing at 200."""
        _, owner, sec, value, size, _ = self.symbol(obj, index)
        if owner is None or not 0 < sec < len(owner.sh) or owner.relocations(sec) or \
                not owner.section_name(sec).startswith('.rodata..L'):
            return []
        raw, s = owner.section(sec), self.node.target.secs['.rodata']
        blob, align = self.node.data[s['offset']:s['offset'] + s['size']], max(1, owner.sh[sec][8])
        out, at = [], blob.find(raw) if raw else -1
        while at >= 0 and len(out) <= LIMIT:
            if (s['address'] + at) % align == 0:
                out.append(s['address'] + at + value + add)
            at = blob.find(raw, at + 1)
        return out if len(out) <= LIMIT else []

    @staticmethod
    def surroundings(node, start, values):
        """The value whose surroundings are named nearest to the window; None if two are equally near."""
        to, places = index(node)
        best = []
        for v in values:
            low, high = np.searchsorted(to, (v + 4 - SPAN, v + 4 + SPAN))
            if low < high:
                gap = np.abs(places[low:high] - start)
                i = int(gap.argmin())
                best.append((int(gap[i]), abs(int(to[low + i]) - v - 4), v))
        best.sort()
        return best[0][2] if best and (len(best) == 1 or best[0][:2] < best[1][:2]) else None

    def place(self, obj, sec, offset, size, start):
        rows = super().place(obj, sec, offset, size, start)
        fields = {at - offset: (index, add) for at, (_, index, add) in obj.relocations(sec).items()}
        groups = defaultdict(list)
        for row in rows:
            number, add = fields[row[0]]
            symbol = self.symbol(obj, number)
            if row[1] in deep.BRANCH and self.entry(obj, number, add):
                more = self.registered(self.entry(obj, number, add)[0])
            elif row[1] in deep.BRANCH and symbol[5] == placer.FUNC and symbol[1] is None:
                more = self.registered(symbol[0])
            else:
                more = []
            if more:
                copies = sorted({v - 4 for v in more} | self.values(obj, row[1], number, add))
                row[3:] = ['named', min(copies, key=lambda v: (abs(v - start), v)), copies]
            elif row[1] == placer.PC32 and (LOCAL.match(row[2]) or not row[3]):
                values = self.values(obj, row[1], number, add)
                if len(values) >= 200:
                    values = self.copies(obj, number, add)
                if len(values) > 1:
                    local = LOCAL.match(row[2])
                    groups[local.groups() if local else row[2]].append((row, sorted(values)))
        for group in groups.values():
            group.sort(key=lambda g: (len(g[1]), g[0][0]))
            anchor = None
            for row, values in group:
                if anchor is None:
                    anchor = self.surroundings(self.node, start, values)
                    if anchor is not None:
                        row[3:] = ['range', anchor, values]
                else:
                    row[3:] = ['beside', min(values, key=lambda v: (abs(v - anchor), v)), values]
        return rows


def verdict(node, row, body):
    """The checks of marks.py and alone.py, after the choices of the three rules were made again."""
    plain, start = dict(row, fields=[dict(f) for f in row['fields']]), int(row['start'], 16)
    require(start in node.target.fdes, f'{start:#x}: not a function')
    anchors = {LOCAL.match(f['symbol']).groups(): f['value'] for f in row['fields']
               if f['rule'] == 'range' and LOCAL.match(f['symbol'])}
    for f in plain['fields']:
        where, copies = f"{start:#x}+{f['offset']:#x}", f['copies']
        if f['rule'] == 'named':
            symbol = re.sub(r'^\.text(\.unlikely)?\.', '', f['symbol'])
            known = {to - 4 for part, starts in Placer.INPUTS.items() if part in f['symbol'] for va in starts
                     for to in twins(node, va)} or \
                {to - 4 for va in Placer.NAMES.get(symbol, ()) for to in twins(node, int(va, 16))}
            require(known and known <= set(copies), f'{where}: functions of the symbol are missing')
            want = min(copies, key=lambda v: (abs(v - start), v))
        elif f['rule'] == 'range':
            want = Placer.surroundings(node, start, copies)
        elif f['rule'] == 'beside':
            local = LOCAL.match(f['symbol'])
            require(local and local.groups() in anchors, f'{where}: no constant of the unit is placed by range')
            want = min(copies, key=lambda v: (abs(v - anchors[local.groups()]), v))
        else:
            continue
        require(want == f['value'], f'{where}: value is not the choice of rule {f["rule"]}')
        f['rule'], f['copies'] = 'witness', []
    (marks if any(f['rule'] == 'mark' for f in plain['fields']) else alone).verdict(node, plain, body)


def controls(node, rows, bodies):
    """Corruptions of one bit or one entry; every one must be rejected."""
    def field(row, rule):
        return next(f for f in row['fields'] if f['rule'] == rule and (rule != 'named' or len(f['copies']) > 1))

    def code(row):
        damaged = bytearray.fromhex(row['body'])
        damaged[0] ^= 1
        row['body'] = damaged.hex()

    def other(rule):
        def damage(row):
            f = field(row, rule)
            f['value'] = next(v for v in f['copies'] if v != f['value'])
        return damage

    cases = [('content', 'placed value bit', lambda r: field(r, 'content').update(
                  value=field(r, 'content')['value'] ^ 1)),
             ('content', 'compiled code bit', code),
             ('content', 'field offset', lambda r: field(r, 'content').update(
                 offset=field(r, 'content')['offset'] ^ 1)),
             ('content', 'field removed', lambda r: r['fields'].remove(field(r, 'content'))),
             ('content', 'rule name', lambda r: field(r, 'content').update(rule='')),
             ('content', 'window start', lambda r: r.update(start=hex(int(r['start'], 16) ^ 16))),
             ('content', 'window size', lambda r: r.update(bytes=r['bytes'] - 1)),
             ('named', 'named: function left out', lambda r: field(r, 'named')['copies'].remove(
                 field(r, 'named')['value']))]
    cases += [(rule, f'{rule}: other equal copy', other(rule)) for rule in ('named', 'range', 'beside')]
    for rule, name, damage in cases:
        i = next((i for i, r in enumerate(rows) if any(
            f['rule'] == rule and (rule != 'named' or len(f['copies']) > 1) for f in r['fields'])), None)
        if i is None:
            continue
        row = raw_equal.copy.deepcopy(rows[i])
        damage(row)
        raw_equal.reject(name, node, row, bodies[i])
    raw_equal.reject('placed.bin bit', node, rows[0], bytes([bodies[0][0] ^ 1]) + bodies[0][1:])
    unblinded = raw_equal.copy.copy(node)
    unblinded.data, unblinded.seen = node.target.data, {}
    raw_equal.reject('unblinded window', unblinded, rows[0], bodies[0])


raw_equal.placer.Placer, raw_equal.verdict, raw_equal.controls = Placer, verdict, controls

if __name__ == '__main__':  # ranges.py: does the registry still name every function of names.json?
    listed = json.loads((HERE / 'names.json').read_text())
    now = registered_names(set(listed))
    missing = [(name, va) for name, starts in listed.items() for va in starts if va not in now.get(name, ())]
    print(f'{sum(map(len, listed.values()))} registered functions of {len(listed)} symbols, missing: {missing}')
    sys.exit(bool(missing))
