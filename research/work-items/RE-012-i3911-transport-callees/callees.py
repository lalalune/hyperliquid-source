#!/usr/bin/env python3
"""The callees of the 238 counted transport functions of node #115 (#3911), compiled against real.

  callees.py --check      compare every table with the bytes of #115 and with each other, print the counts
  callees.py --self-test  corrupted controls; each must be rejected

#115 is parsed, never run. Nothing is compiled here: rebuild/ holds the scripts that compiled the bodies whose digests are in
bodies.tsv and callers.tsv.
"""
from collections import Counter
import csv
import hashlib
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
sys.path[:0] = [str(ITEMS / 'RE-001-node115-relocation-engine'), str(ITEMS.parents[1] / 'tools')]
import engine  # noqa: E402

SAME, IMPORT, FUNCTION, STANDIN, WRONG, UNKNOWN = CLASSES = (
    'same code', 'import', 'same function', 'stand-in', 'contradiction', 'unknown')
BINDINGS = ITEMS / 'RE-012-i3911-transport-compiled-operands' / 'bindings.tsv'
TABLES = 'functions callees callers bodies destinations pairs contradictions near'.split()


def require(good, text):
    if not good:
        raise ValueError(text)


def rows(path):
    with path.open() as f:
        return list(csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE))


def load():
    return {name: rows(HERE / f'{name}.tsv') for name in TABLES}


class Target:
    """What the check reads from #115."""

    def __init__(self):
        self.image, self.held = engine.Image(), {}

    def final(self, va):
        """The function or import that an address leads to, or None: a GOT slot and a .plt entry are followed."""
        image, section = self.image, self.image.section(va)
        if section == '.got':
            to = image.got.get(va)
            if isinstance(to, str):
                return to[7:] if to.startswith('import:') else None
            return hex(to) if to in image.starts else None
        if section == '.plt':
            return image.plt[va][7:] if va in image.plt else None
        return hex(va) if va in image.starts else None

    def operands(self, start):
        """field -> address that the operand holds, for operands that leave the function."""
        if start not in self.held:
            size, found = self.image.starts[start], {}
            body = self.image.read(start, size)
            for field, (form, after, _) in engine.decode(body, start)[0].items():
                if form in ('rip', 'branch'):
                    to = start + after + struct.unpack_from('<i', body, field)[0]
                    if not start <= to < start + size:
                        found[field] = to
            self.held[start] = found
        return self.held[start]

    def digest(self, start, holes):
        """SHA-256 of a function's code with the relocation fields of the compiled body set to zero."""
        body = bytearray(self.image.read(start, self.image.starts[start]))
        for at, width in (map(int, h.split(':')) for h in holes.split()):
            body[at:at + width] = bytes(len(body[at:at + width]))
        return hashlib.sha256(body).hexdigest()

    def slot(self, start, field):
        """The function that a pointer in used data holds; field is operand[offset][offset]..."""
        first, *steps = re.findall(r'\d+', field)
        at = self.operands(start).get(int(first))
        require(at is not None, f'{start:#x}+{field}: no operand')
        if self.image.section(at) == '.got':
            at = self.image.got[at]
        for step in steps:
            at = self.image.relative(at + int(step))
            require(isinstance(at, int), f'{start:#x}+{field}: no pointer')
        return self.final(at)


def check(target, t):
    """Every statement of the tables that #115 can answer. Returns the number of comparisons by kind."""
    done, image = Counter(), target.image
    functions = {int(r['start'], 16): int(r['size']) for r in t['functions']}
    require(len(functions) == len(t['functions']) == 238, 'the list has another number of functions')
    for start, size in functions.items():
        require(image.starts.get(start) == size, f'{start:#x}: not a function of {size} bytes')
    done['functions'] = len(functions)

    # 1. One row per operand, no operand without a row, and the destination of #115 in each.
    want = {(start, str(field)): target.final(to) for start in functions for field, to in target.operands(start).items()}
    want = {k: v for k, v in want.items() if v is not None}
    have = {}
    for r in t['callees']:
        key = int(r['function'], 16), r['field']
        require(key not in have, f"{r['function']}+{r['field']}: two rows")
        have[key] = r['destination']
        require(r['class'] in CLASSES, f"{r['function']}+{r['field']}: class {r['class']}")
    operands = {k: v for k, v in have.items() if '[' not in k[1]}
    require(operands.keys() == want.keys(), f'{len(operands.keys() ^ want.keys())} operands without a row or rows without an operand')
    for (start, field), to in have.items():
        real = want[start, field] if '[' not in field else target.slot(start, field)
        require(real == to, f'{start:#x}+{field}: {to}, #115 has {real}')
    done['operands'], done['pointers in used data'] = len(operands), len(have) - len(operands)

    # 2. The compiled bodies: equal code or not, by digest.
    bodies, equal = {r['body']: r for r in t['bodies']}, {}
    for key, r in bodies.items():
        start = int(r['destination'], 16)
        equal[key] = image.starts[start] == int(r['size']) and target.digest(start, r['holes']) == r['sha256']
    done['compiled bodies with equal code'] = sum(equal.values())
    done['compiled bodies with other code'] = len(equal) - sum(equal.values())
    for r in t['callees']:
        at = f"{r['function']}+{r['field']}"
        if not r['body']:
            require(r['build'][:1] in ('', '*', '~') or r['class'] == IMPORT or r['kind'] in ('allocator', 'declared'), f'{at}: no body recorded')
            continue
        if r['also'][:1] == '*':  # equal code in the build that the older table names, other code in this one
            require(r['class'] == SAME and not equal[r['body']], f"{at}: {r['class']} by {r['also']}")
            continue
        own = r['also_body'] or r['body']
        require(bodies[own]['destination'] == r['destination'], f'{at}: body {own} is of another function')
        require(equal[own] == (r['class'] == SAME), f"{at}: {r['class']}, the digests say {'equal' if equal[own] else 'other'} code")
        if r['also_body']:
            require(not equal[r['body']], f'{at}: the first build has equal code already')
        done['classes backed by a digest'] += 1

    # 3. The callers come out of the build that the row names.
    callers = {}
    for r in t['callers']:
        start = int(r['function'], 16)
        require(image.starts[start] == int(r['size']) and target.digest(start, r['holes']) == r['sha256'],
                f"{r['function']}: the caller of build {r['build']} has other code")
        callers.setdefault(r['function'], set()).add(r['build'])
    for r in t['callees']:
        if r['build'] and r['build'][0] not in '*~':
            require(r['build'] in callers.get(r['function'], ()), f"{r['function']}: no caller from {r['build']}")
    done['callers rebuilt'] = len(callers)

    # 4. Rows of the older table: same destination, name and verdict there, as long as that packet has the row.
    old = {(r['function'], r['field']): r for r in rows(BINDINGS)}
    for r in t['callees']:
        if '*' not in (r['build'][:1], r['also'][:1]):
            continue
        o = old.get((r['function'], r['field']))
        require(o and o['dest'] == r['destination'] and (r['also'] or o['name'] == r['compiled']),
                f"{r['function']}+{r['field']}: not in bindings.tsv")
        require(not (r['class'] == SAME and o['proof'] != 'code'), f"{r['function']}+{r['field']}: bindings.tsv shows no equal code")
        done['rows taken from bindings.tsv'] += 1

    near = {(r['function'], r['field']): (r['destination'], '~' + r['build'], r['compiled']) for r in t['near']}
    for r in t['callees']:
        if r['build'][:1] == '~':
            require(near.get((r['function'], r['field'])) == (r['destination'], r['build'], r['compiled']) and r['class'] != SAME,
                    f"{r['function']}+{r['field']}: not in near.tsv")
            done['rows named by a build with another size'] += 1

    # 5. Every class other than equal code and imports has its reason.
    said = {(r['destination'], r['compiled'], r['class']): r for r in t['pairs']}
    used = Counter()
    for r in t['callees']:
        if r['class'] in (FUNCTION, STANDIN, WRONG) and r['kind'] != 'allocator':
            key = r['destination'], plain(r['compiled']), r['class']
            require(key in said and said[key]['reason'], f"{r['function']}+{r['field']}: no reason for {key}")
            used[key] += 1
    require({k: int(r['operands']) for k, r in said.items()} == dict(used), 'pairs.tsv counts other operands')
    done['pairs with a reason'] = len(said)

    # 6. Which destinations any build gives.
    places = Counter(have.values())
    for r in t['destinations']:
        require(places[r['destination']] == int(r['operands']), f"{r['destination']}: {places[r['destination']]} operands")
        if r['body']:
            require(bodies[r['body']]['destination'] == r['destination'] and equal[r['body']], f"{r['destination']}: no equal code")
            done['destinations with equal code in a build'] += 1
        elif r['build']:
            done['destinations with equal code by bindings.tsv'] += 1
        else:
            done['destinations without equal code in a build'] += 1
    require({d for d in places if d.startswith('0x')} == {r['destination'] for r in t['destinations']}, 'destinations.tsv lists others')

    # 7. Contradictions of any build, and the build that is free of them.
    by = {(r['function'], r['field']): r for r in t['callees']}
    for r in t['contradictions']:
        at, own = f"{r['function']}+{r['field']}", by[r['function'], r['field']]
        require(own['destination'] == r['destination'] and r['reason'], f'{at}: contradiction with another destination')
        if r['sha256']:
            to = int(r['destination'], 16)
            require(image.starts[to] != int(r['size']) or target.digest(to, r['holes']) != r['sha256'], f'{at}: not another function')
        if r['corrected_build']:
            require(own['class'] == SAME and own['build'] == r['corrected_build'] and own['compiled'] == r['corrected'], f'{at}: not corrected')
            done['contradictions with a corrected source'] += 1
        else:
            require(own['class'] == WRONG, f'{at}: open, but called {own["class"]}')
            done['open contradictions'] += 1
    require({k for k, r in by.items() if r['class'] == WRONG} <= {(r['function'], r['field']) for r in t['contradictions']}, 'a contradiction is not listed')
    return done


def plain(name):
    """A mangled Rust name as a path; other names unchanged."""
    if not name.startswith('_ZN'):
        return name
    at, parts = 3, []
    while at < len(name) and name[at].isdigit():
        digits = re.match(r'\d+', name[at:])[0]
        at += len(digits)
        parts.append(name[at:at + int(digits)])
        at += int(digits)
    if parts and re.fullmatch(r'h[0-9a-f]{16}', parts[-1]):
        parts.pop()
    text = '::'.join(p[1:] if p.startswith('_$') else p for p in parts)
    for a, b in (('$LT$', '<'), ('$GT$', '>'), ('$RF$', '&'), ('$BP$', '*'), ('$C$', ','), ('$LP$', '('), ('$RP$', ')'), ('$u20$', ' '),
                 ('$u7b$', '{'), ('$u7d$', '}'), ('$u5b$', '['), ('$u5d$', ']'), ('$u3b$', ';'), ('$u27$', "'"), ('$u2b$', '+'), ('..', '::')):
        text = text.replace(a, b)
    return text


def report(t, done):
    for name, n in done.items():
        print(f'{n:6} {name}')
    for title, slots in (('operand', False), ('pointer in used data', True)):
        count = Counter((r['class'], r['kind']) for r in t['callees'] if ('[' in r['field']) == slots)
        print(f'{title}: {sum(count.values())}')
        for c in CLASSES:
            kinds = {k: n for (d, k), n in sorted(count.items()) if d == c}
            if kinds:
                print(f'{sum(kinds.values()):6} {c}', '' if set(kinds) == {''} else ', '.join(f'{k or "same build"} {n}' for k, n in kinds.items()))
    for r in t['contradictions']:
        print(f"contradiction {r['function']}+{r['field']}: #115 {r['destination']}, {r['build']} has {plain(r['compiled'])};",
              f"{r['corrected_build']} has {plain(r['corrected'])}, equal code" if r['corrected_build'] else 'open')


def self_test(target, t):
    def changed(table, pick, **new):
        i = next(i for i, r in enumerate(t[table]) if pick(r))
        return {**t, table: t[table][:i] + [{**t[table][i], **{k: f(t[table][i][k]) for k, f in new.items()}}] + t[table][i + 1:]}

    own = lambda r: r['body'] and not r['also_body'] and '[' not in r['field']  # noqa: E731
    first = next(r for r in t['callees'] if own(r) and r['class'] == SAME)
    cases = {
        'an operand without a row': {**t, 'callees': t['callees'][1:]},
        'a row twice': {**t, 'callees': t['callees'] + t['callees'][:1]},
        'a destination 16 bytes further': changed('callees', lambda r: own(r), destination=lambda d: hex(int(d, 16) + 16)),
        'another import': changed('callees', lambda r: r['class'] == IMPORT, destination=lambda d: d + 'x'),
        'a pointer to another function': changed('callees', lambda r: '[' in r['field'], destination=lambda d: first['destination']),
        'a stand-in called equal code': changed('callees', lambda r: own(r) and r['class'] == STANDIN, **{'class': lambda c: SAME}),
        'equal code called a contradiction': changed('callees', lambda r: r is first, **{'class': lambda c: WRONG}),
        'a digest with one digit changed': changed('bodies', lambda r: r['body'] == first['body'],
                                                   sha256=lambda s: ('1' if s[0] == '0' else '0') + s[1:]),
        'a hole moved by one byte': changed('callers', lambda r: r['holes'],
                                            holes=lambda h: ' '.join([f"{int(h.split(':')[0]) + 1}:{h.split(':', 1)[1].split()[0]}", *h.split()[1:]])),
        'a pair without a reason': changed('pairs', lambda r: True, reason=lambda s: ''),
        'a pair that is missing': {**t, 'pairs': t['pairs'][1:]},
        'a caller left out': {**t, 'callers': [r for r in t['callers'] if r['function'] != first['function']]},
        'a function left out': {**t, 'functions': t['functions'][1:]},
        'a corrected contradiction called open': changed('contradictions', lambda r: r['corrected_build'], corrected_build=lambda b: ''),
        'a destination with a count off by one': changed('destinations', lambda r: True, operands=lambda n: str(int(n) + 1)),
    }
    for name, bad in cases.items():
        try:
            check(target, bad)
        except ValueError as error:
            print(f'control: {name}: rejected ({str(error)[:100]})')
        else:
            raise SystemExit(f'control: {name}: ACCEPTED')


def main():
    modes = sys.argv[1:] or ['--check', '--self-test']
    if not set(modes) <= {'--check', '--self-test'}:
        raise SystemExit(__doc__)
    target, tables = Target(), load()
    done = check(target, tables)
    if '--check' in modes:
        report(tables, done)
    if '--self-test' in modes:
        self_test(target, tables)


if __name__ == '__main__':
    main()
