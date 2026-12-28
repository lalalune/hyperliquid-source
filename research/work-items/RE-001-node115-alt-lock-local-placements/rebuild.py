"""Place the unit-local helper operands of the #115 lock scopes. Use --write to update the packet."""
import argparse
import bisect
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = HERE.parent
sys.path.insert(0, str(ROOT/'tools'))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
WAVE = ITEMS/'RE-001-i3906-foundation-relocations-wave2'
ORDER = ITEMS/'RE-002-node115-lock-order-link/linked-comparison.json'
RELEASE = ITEMS/'RE-001-node115-foundation-lock-release/records.json'
ADAPTERS = ('lock-acquire', 'lock-release', 'occurrences')
SCOPES = ('lock-snapshot', 'lock-owned', 'lock-results', 'lock-shared', 'lock-info')
# The lsr table of wave 2 was read from this scope. Its row keeps the unplaced image.
RESERVED = 0x29b30c0
DISPLAY = 'LimitedDisplay$LT$T$GT$$u20$as$u20$core..fmt..Display'
DEBUG = 'LimitedDisplay$LT$T$GT$$u20$as$u20$core..fmt..Debug'


def digest(data):
    return sha256(data).hexdigest()


def require(ok, what):
    if not ok:
        raise ValueError(what)


def load(path):
    return json.loads(path.read_bytes())


class Target:
    def __init__(self):
        self.data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
        require(digest(self.data) == NODE, 'target')
        text, = (s for s in sections(self.data) if s['name'] == '.text')
        self.delta = text['offset']-text['address']
        self.ends = {r['start']: r['end'] for r in fde_extents(self.data)[1] if r['section'] == '.text'}

    def body(self, start):
        return self.data[start+self.delta:self.ends[start]+self.delta]

    def operand(self, start, rel):
        value, = struct.unpack_from('<i', self.body(start), rel['offset'])
        return value if rel['kind'] == 22 else start+rel['offset']+value-rel['addend']


def role(symbol):
    if DISPLAY in symbol:
        return 'display'
    if DEBUG in symbol:
        return 'debug'
    for name, key in (('Pop$LT$F$GT$', 'pop'), ('eager7destroy', 'destroy'), ('SpecFromIter', 'collector')):
        if name in symbol:
            return key
    return 'constant' if 'Lanon.' in symbol else None


def units(target):
    """One entry per compilation unit, read from helper functions and never from a scope."""
    pops = {r['start']: r for r in load(RELEASE)['records'] if r['end']-r['start'] == 515}
    # The collectors are matched in full and follow the same link order as the destructors.
    collectors = sorted(int(r['id'].rsplit('-', 1)[1], 16) for r in load(ORDER)['records'] if r['length'] == 525)
    require(len(pops) == len(collectors) == 4, 'helper copies')
    debug = defaultdict(dict)
    for name in ADAPTERS:
        for r in load(ITEMS/f'RE-001-node115-foundation-{name}/records.json')['records']:
            if r['end']-r['start'] != 120 or DEBUG not in r['symbol']:
                continue
            rels = {x['offset']: x for x in r['relocations']}
            table, = (b for b in r['bindings'] if 'Lanon.' in b['symbol'] and b['symbol'].endswith('.0'))
            vtable = target.operand(r['start'], rels[table['offset']])
            old = debug[vtable].setdefault(r['symbol'], r['start'])
            require(old == r['start'], 'two adapters for one unit')
    out = []
    for pop, collector in zip(sorted(pops), collectors, strict=True):
        row = pops[pop]
        rels = {x['offset']: x for x in row['relocations']}
        unit = dict(pop=pop, collector=collector)
        for b in row['bindings']:
            if role(b['symbol']) in ('destroy', 'display'):
                value = target.operand(pop, rels[b['offset']])
                require(unit.setdefault(role(b['symbol']), value) == value, 'destructor operand')
        # The Display adapter holds the same private fmt::Write vtable as its unit's Debug adapters.
        body = target.body(unit['display'])
        at = body.index(bytes.fromhex('488d35'))+3
        unit['vtable'] = unit['display']+at+4+struct.unpack_from('<i', body, at)[0]
        unit['debug'] = debug.get(unit['vtable'], {})
        out.append(unit)
    return out


def nearest(rows, start):
    return min(rows, key=lambda u: abs(u['pop']-start))


def put(code, start, rel, destination):
    at = rel['offset']
    require(code[at:at+4] == bytes(4) and rel['kind'] in (2, 4), 'open field')
    struct.pack_into('<i', code, at, destination+rel['addend']-start-at)


def scopes():
    """The wave 2 images with the compiler symbol of each open field."""
    wave = load(WAVE/'comparison.json')
    code = (WAVE/'placed.bin').read_bytes()
    inputs = {w['id']: w for w in load(WAVE/'inputs.json')['windows']}
    cache = {}
    for r in wave['records']:
        kind = r['packet'].removeprefix('RE-001-node115-foundation-')
        if kind not in SCOPES or r['start'] == RESERVED:
            continue
        ref = inputs[r['id']]['relocations']
        item = cache.setdefault(ref['path'], load(ROOT/ref['path']) if ref['path'] not in cache else None) \
            if ref['path'] not in cache else cache[ref['path']]
        for key in ref['pointer'][:-1]:
            item = item[key]
        names = {b['offset']: b['symbol'] for b in item['bindings']}
        yield dict(id=r['id'], start=r['start'], end=r['end'], packet=kind, names=names,
                   all=item['relocations'], open=r['relocations'],
                   code=code[r['source_offset']:r['source_offset']+r['end']-r['start']])


def predict(rows, table, target, pick=nearest):
    """Return frozen placements. A constant comes from another scope of the same packet and unit."""
    groups = defaultdict(list)
    for r in rows:
        groups[r['packet'], nearest(table, r['start'])['pop']].append(r)
    plans = []
    for r in rows:
        unit = pick(table, r['start'])
        peers = [p for p in groups[r['packet'], nearest(table, r['start'])['pop']] if p is not r]
        constants = defaultdict(set)
        for p in peers:
            for rel in p['all']:
                if role(p['names'][rel['offset']]) == 'constant':
                    constants[rel['kind'], p['names'][rel['offset']]].add(target.operand(p['start'], rel))
        plan = {}
        for rel in r['open']:
            name = r['names'][rel['offset']]
            key = role(name)
            value = None
            if key == 'debug':
                value = unit['debug'].get(name)
            elif key == 'constant':
                found = constants[rel['kind'], name]
                value = next(iter(found)) if len(found) == 1 else None
            elif key:
                value = unit[key]
            if value is not None:
                plan[rel['offset']] = (key, value)
        plans.append(plan)
    return plans


def run():
    target = Target()
    table = units(target)
    rows = sorted(scopes(), key=lambda r: r['start'])
    plans = predict(rows, table, target)
    swapped = predict(rows, table, target, lambda t, s: t[(t.index(nearest(t, s))+2) % 4])
    records, code, totals, rules = [], bytearray(), Counter(), Counter()
    for r, plan, wrong in zip(rows, plans, swapped, strict=True):
        start, body = r['start'], target.body(r['start'])
        require(len(body) == r['end']-start, 'extent')
        linked = bytearray(r['code'])
        left = [x for x in r['open'] if x['offset'] not in plan]
        for x in r['open']:
            if x['offset'] in plan:
                put(linked, start, x, plan[x['offset']][1])
        placed = [dict(offset=o, role=k, destination=v) for o, (k, v) in sorted(plan.items())]
        result = compare(bytes(linked), body, left)
        misses = [x['offset'] for x in r['open'] if x['offset'] in plan
                  and linked[x['offset']:x['offset']+4] != body[x['offset']:x['offset']+4]]
        require(not misses, f'{start:#x} misses {misses}')
        require(result['relocation_qualified'], f'{start:#x} comparison')
        for x in r['open']:
            if x['offset'] not in plan:
                continue
            bad = bytearray(linked)
            bad[x['offset']:x['offset']+4] = bytes(4)
            put(bad, start, x, plan[x['offset']][1]+8)
            require(not compare(bytes(bad), body, left)['relocation_qualified'], 'shift accepted')
            # A helper from another unit must not fit.
            if x['offset'] in wrong and plan[x['offset']][0] != 'constant':
                require(wrong[x['offset']][1] != target.operand(start, x), 'other unit accepted')
                totals['other_unit_rejected'] += 1
        before = compare(r['code'], body, r['open'])
        rules.update(k for k, _ in plan.values())
        totals.update(bytes=len(body), raw_before=before['raw_equal_bytes'], raw_after=result['raw_equal_bytes'],
                      placed=len(plan), open=len(left))
        records.append(dict(id=r['id'], start=start, end=r['end'], packet=r['packet'],
                            unit=nearest(table, start)['pop'], source_offset=len(code),
                            source_body_sha256=digest(linked), target_body_sha256=digest(body),
                            prior_body_sha256=digest(r['code']), placements=placed,
                            relocations=[{**x, 'symbol': r['names'][x['offset']]} for x in left]))
        code += linked
    return dict(target_sha256=NODE, units=table, totals=dict(totals), rules=dict(sorted(rules.items())),
                records=records), bytes(code)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    report, image = run()
    text = json.dumps(report, indent=1)+'\n'
    if args.write:
        (HERE/'records.json').write_text(text, encoding="utf-8")
        (HERE/'linked-code.bin').write_bytes(image)
    else:
        require((HERE/'records.json').read_text(encoding="utf-8") == text and (HERE/'linked-code.bin').read_bytes() == image, 'packet')
    print(len(report['records']), report['totals'], report['rules'])
