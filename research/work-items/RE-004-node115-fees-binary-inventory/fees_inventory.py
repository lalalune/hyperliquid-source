#!/usr/bin/env python3
"""Function list of component fees (issue #3913) of node #115, decided from the binary. See README.md.

  fees_inventory.py --write     decide every candidate with the registry as it is now: fees.tsv, to-match.tsv, summary.json
  fees_inventory.py --check     decide again from the binary and the owners recorded in fees.tsv; compare; run the corruption controls
  fees_inventory.py --apply     decide again with the registry as it is now, refuse if the counted functions differ from fees.tsv, and put the three
                                counts and this packet into the fees row of research/progress.json
  fees_inventory.py --live      compare the recorded owners and compare states with the registry as it is now (reports, never fails)
The node is read as data and never run. rules.py, features.py and scan.py do not open the registry. Its owner column is used here for two
things only: a function registered under fees stays counted, and a function the binary does not tie to fees keeps the owner it has.
"""
import collections, csv, json, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'AGENTS.md').is_file())
sys.dont_write_bytecode = True
sys.path[:0] = [str(HERE), str(ROOT / 'tools')]
import features, rules  # noqa: E402,E401
from spec import UTILITY  # noqa: E402

PACKET = 'research/work-items/RE-004-node115-fees-binary-inventory'
TYPES = ROOT / 'research/work-items/RE-001-node115-function-owners/type-owners.tsv'
COLUMNS = 'start end bytes decision counted rule evidence registry_owner registered raw_equal'.split()
DEFAULT_METHOD = 140  # no serde default method of a visitor is longer; the shortest reader that holds a visitor of fees has 1,469 bytes
FIELD_WRITER = 300
hexes = lambda s: ' '.join('%#x' % x for x in sorted(s))  # noqa: E731


def table(path):
    with Path(path).open() as f:
        return list(csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE))


class Facts:
    """What the binary shows about type names, beyond features.Binary."""

    def __init__(self, b):
        self.b = b
        self.owner = {r['type']: r['owner'] for r in table(TYPES)}
        self.fees = {t for t, o in self.owner.items() if o == 'component:fees'}
        self.derive = {a: {t.split('::')[0] for t in v} for a, v in b.types.items()}
        # Expected vtable of a visitor: drop, size, align, then `expecting`, a small function whose text names the type.
        self.expected = collections.defaultdict(set)
        for a, types in self.derive.items():
            if types and b.size[a] < 64:
                for slot in b.slots.get(a, ()):
                    for user in b.data_users.get(slot - 0x18, ()):
                        self.expected[user] |= types
        self.known = set().union(*self.derive.values()) | set(self.owner)

    def up(self, a):
        return self.b.callers[a] | self.b.taken[a] | self.b.slot_users.get(a, set())

    def visitor(self, a):
        """Types whose visitor the function hands to a serde default method."""
        return {t for c in self.b.callees[a] if self.b.size[c] <= DEFAULT_METHOD for t in self.expected.get(c, ())}

    def test(self, a, check):
        """One condition of decisions.tsv, tested in the binary."""
        kind, _, value = check.partition(':')
        b = self.b
        if kind == 'callers':
            return self.up(a) == {int(x, 16) for x in value.split(',')}
        if kind == 'calls':
            return int(value, 16) in b.callees[a]
        if kind == 'called-by':
            return int(value, 16) in self.up(a)
        if kind == 'expected':
            return value in self.expected.get(a, ())
        if kind == 'visitor':
            return value in self.visitor(a)
        if kind == 'name':
            return any(value in n for n in b.names[a]) or any(value in t for t in b.texts[a])
        if kind == 'location':
            return any(x[0].startswith(value) for x in b.locations[a])
        if kind == 'no-foreign-location':
            return all(features.re.match(UTILITY, x[0]) for x in b.first_party(a))
        if kind == 'only-from-fees':
            return 'reached-only' in self.why.get(a, ())
        raise ValueError(check)


def decide(b, facts, result, owners, hand):
    """start -> (decision, counted, rule, evidence). `owners`: start -> 'component' or 'component/dependency'."""
    out, bad = {}, []
    facts.why = result.why
    fees = lambda a: owners.get(a) == 'fees'  # noqa: E731
    first_party = lambda a: owners.get(a) and '/' not in owners[a]  # noqa: E731

    def put(a, decision, rule, text):
        out.setdefault(a, (decision, 'yes' if decision == 'fees' else 'no', rule, text))
    for a, r in hand.items():
        if a not in b.end:
            bad.append('%#x starts no function' % a)
            continue
        failed = [c for c in r['checks'].split() if not facts.test(a, c)]
        if failed:
            bad.append('%#x fails %s' % (a, ' '.join(failed)))
        put(a, r['decision'], 'by-hand', r['reason'] + (' [tested: %s]' % r['checks'] if r['checks'] else ''))
    for a in b.starts:
        own = facts.derive[a] & facts.fees
        bare = facts.fees.intersection(b.names[a])
        expected = facts.expected.get(a, set()) & facts.fees
        if own:
            put(a, 'fees', 'derive-text', 'derive text names ' + ' '.join(sorted(own)))
        elif bare and len(bare) >= len(facts.known.intersection(b.names[a]) - facts.fees) and not (first_party(a) and not fees(a)):
            put(a, 'fees', 'type-name', 'passes the type name ' + ' '.join(sorted(bare)))
        elif expected and b.size[a] > DEFAULT_METHOD:
            put(a, 'fees', 'expected-type', 'holds the visitor whose Expected vtable names ' + ' '.join(sorted(expected)))
    for a in b.starts:
        if fees(a) and a not in out:
            v = result.why.get(a, {})
            strong = {k: t for k, t in v.items() if rules.RULES[k][0] != 'lead'}
            if strong:
                put(a, 'fees', ' '.join(strong), '; '.join(strong.values()))
            else:
                put(a, 'fees', 'owner-on-main', 'registered under fees; no rule finds it and nothing in #115 proves another owner'
                    + ('; ' + '; '.join('%s: %s' % x for x in v.items()) if v else '') + '; reached from ' + (hexes(sorted(facts.up(a))[:4]) or 'no direct reference'))
    # A small serializer that writes one named field and is called only by a counted fees writer
    counted = {a for a, v in out.items() if v[1] == 'yes'}
    for a in b.starts:
        up = facts.up(a)
        if a not in out and up and up <= counted and b.size[a] <= FIELD_WRITER and (owners.get(a) or '').endswith('/vendored-crates'):
            keys = [n for n in b.names[a] if len(n) >= 5 and features.re.fullmatch(r'[a-z][a-zA-Z_]*', n)]
            if keys:
                put(a, 'fees', 'field-writer', 'writes one field (key text cut from the merged string table: %s); called only by the fees writer %s' % (max(keys, key=len), hexes(up)))
    counted = {a for a, v in out.items() if v[1] == 'yes'}
    touching = {a for a in b.starts if a not in out and (b.callees[a] & counted or (facts.up(a) and facts.up(a) <= counted) or facts.fees.intersection(b.names[a]))}
    candidates = set(result.why) | touching | {a for a, o in owners.items() if o.startswith('fees')}
    for a in sorted(candidates - set(out)):
        v = result.why.get(a, {})
        calls = hexes(sorted(b.callees[a] & counted)[:4])
        text = '; '.join('%s: %s' % x for x in v.items()) or ('calls ' + calls if calls else 'reached only from counted functions' if a in touching else 'registered as a dependency of fees')
        files = sorted({x[0] for x in b.first_party(a) if not features.re.match(UTILITY, x[0])})
        o = owners.get(a)
        if o and '/' in o:
            put(a, 'library', 'owner-on-main', 'names no fees type; ' + text)
        elif o:
            put(a, 'other:' + o, 'owner-on-main', 'no derive text, vtable or field of fees; ' + text)
        elif files:
            put(a, 'not-fees', 'foreign-location', 'its Locations are in ' + ' '.join(files) + '; the link to fees is: ' + text)
        else:
            put(a, 'undecided', 'none', 'only link to fees: ' + text + '. No Location, type, key or vtable names an owner. A match that names its Rust source, or the owner of its callers '
                + (hexes(sorted(facts.up(a))[:4]) or '(none direct)') + ', would decide it')
    return out, bad


def registry():
    """start -> window, for node #115. One shard at a time."""
    index = json.loads((ROOT / 'research/byte-windows.json').read_text())
    out = {}
    for path in [None] + index['shards']:
        for w in (index['windows'] if path is None else json.loads((ROOT / path).read_text())['windows']):
            if w.get('target') == 'node115':
                out[w['start']] = w
    return out, index


def states(windows, index):
    """start -> (raw_equal, relocation_qualified) from tools/byte_progress.py, run over these windows only."""
    import byte_progress
    wanted = {w['evidence'] for w in windows}

    def paths(v):
        if isinstance(v, dict):
            for x in v.values():
                yield from paths(x)
        elif isinstance(v, list):
            for x in v:
                yield from paths(x)
        elif isinstance(v, str) and v in index['evidence_sha256']:
            yield v
    for w in windows:
        wanted |= set(paths({k: v for k, v in w.items() if k != 'prior_candidate'}))
    small = {k: v for k, v in index.items() if k not in ('windows', 'shards', 'data_windows', 'evidence_sha256')}
    small.update(windows=windows, evidence_sha256={p: index['evidence_sha256'][p] for p in sorted(wanted)})
    folder = ROOT / 'work/fees-binary-inventory'
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / 'windows.json'
    path.write_text(json.dumps(small))
    components = json.loads((ROOT / 'research/components.json').read_text())
    components = components if isinstance(components, list) else components['components']
    full = byte_progress.load_registry
    empty = {'schema_version': 1, 'windows': [], 'data_windows': [], 'evidence_sha256': {}, 'targets': {}}
    byte_progress.load_registry = lambda root, p='': full(root, p) if 'data-windows' not in str(p) else empty
    try:
        coverage = byte_progress.load_coverage(ROOT, str(path.relative_to(ROOT)), components)
    finally:
        byte_progress.load_registry = full
        path.unlink()
    return coverage


def write_rows(b, out, owners, compared):
    for a in sorted(out):
        decision, counted, rule, evidence = out[a]
        raw = compared.get(a)
        yield dict(zip(COLUMNS, ('%#x' % a, '%#x' % b.end[a], str(b.size[a]), decision, counted, rule, ' '.join(evidence.split()), owners.get(a) or '',
                                 'yes' if a in owners else 'no', '' if raw is None else 'yes' if raw[0] else 'no')))


def dump(path, rows, columns=COLUMNS):
    with path.open('w') as f:
        for r in [dict(zip(columns, columns)), *rows]:
            f.write('\t'.join(r[c] for c in columns) + '\n')


def count(rows):
    """Everything summary.json states about the list."""
    mine = [r for r in rows if r['counted'] == 'yes']
    size = lambda s: {'functions': len(s), 'bytes': sum(int(r['bytes']) for r in s)}  # noqa: E731
    by = lambda key: {k: size([r for r in mine if key(r) == k]) for k in sorted({key(r) for r in mine})}  # noqa: E731
    out = {'total_function_windows': size(mine),
           'registered': size([r for r in mine if r['registered'] == 'yes']), 'not_registered': size([r for r in mine if r['registered'] == 'no']),
           'raw_equal': size([r for r in mine if r['raw_equal'] == 'yes']), 'normalized_only': size([r for r in mine if r['raw_equal'] == 'no']),
           'by_rule': by(lambda r: r['rule']), 'by_owner_on_main': by(lambda r: r['registry_owner'] or 'none'),
           'not_counted': {}}
    for r in rows:
        if r['counted'] == 'no':
            k = r['decision'].split(':')[0]
            out['not_counted'].setdefault(k, []).append(r)
    out['not_counted'] = {k: size(v) for k, v in sorted(out['not_counted'].items())}
    return out


def hand():
    return {int(r['start'], 16): r for r in table(HERE / 'decisions.tsv')}


def write(b, facts, result, store=True):
    import subprocess
    windows, index = registry()
    owners = {a: w['component'] + ('/' + w['dependency'] if w.get('dependency') else '') for a, w in windows.items()}
    out, bad = decide(b, facts, result, owners, hand())
    for x in bad:
        print('FAIL ', x)
    if bad:
        raise SystemExit(1)
    mine = [windows[a] for a, v in out.items() if v[1] == 'yes' and a in windows]
    for w in mine:
        if w['end'] != b.end[w['start']]:
            raise SystemExit('window %#x is not one whole function' % w['start'])
    compared = {}
    for r in states(mine, index)['windows']:
        if not r['relocation_qualified']:
            raise SystemExit('window %s differs from #115 outside its relocation fields' % r['id'])
        compared[r['start']] = (r['raw_equal'],)
    rows = list(write_rows(b, out, owners, compared))
    if not store:
        if {r['start'] for r in rows if r['counted'] == 'yes'} != {r['start'] for r in table(HERE / 'fees.tsv') if r['counted'] == 'yes'}:
            raise SystemExit('the registry changed the counted functions since --write; run --write again')
        return count(rows)
    dump(HERE / 'fees.tsv', rows)
    match = sorted((r for r in rows if r['counted'] == 'yes' and not r['raw_equal']), key=lambda r: -int(r['bytes']))
    dump(HERE / 'to-match.tsv', match, 'start end bytes registry_owner evidence'.split())
    head = subprocess.run(['git', 'rev-parse', 'HEAD'], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    s = {'target_sha256': features.scan.SHA, 'issue': 3913, 'component': 'fees', 'registry_commit': head, 'candidates': len(rows), **count(rows)}
    (HERE / 'summary.json').write_text(json.dumps(s, indent=1) + '\n')
    return s


def progress(s):
    path = ROOT / 'research/progress.json'
    data = json.loads(path.read_text())
    row = data['components']['fees']
    row['total_function_windows'] = s['total_function_windows']['functions']
    row['raw_equal_bodies'] = s['raw_equal']['functions']
    row['normalized_only_bodies'] = s['normalized_only']['functions']
    for p in (PACKET + '/README.md', PACKET + '/fees.tsv', 'tests/test_fees_binary_inventory_115.py'):
        if p not in row['evidence']:
            row['evidence'].append(p)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + '\n')


def check(b, facts, result):
    def need(ok, what):
        print(('ok    ' if ok else 'FAIL  ') + what)
        if not ok:
            raise SystemExit(1)
    recorded = table(HERE / 'fees.tsv')
    old = {int(r['start'], 16): r for r in recorded}
    owners = {a: r['registry_owner'] for a, r in old.items() if r['registry_owner']}
    table_of = lambda out: {a: (v[0], v[1], v[2], ' '.join(v[3].split())) for a, v in out.items()}  # noqa: E731
    want = {a: (r['decision'], r['counted'], r['rule'], r['evidence']) for a, r in old.items()}
    out, bad = decide(b, facts, result, owners, hand())
    need(not bad, 'every condition of decisions.tsv holds in #115: %d functions, %d conditions' % (
        len(hand()), sum(len(r['checks'].split()) for r in hand().values())))
    need(table_of(out) == want, 'fees.tsv is reproduced: %d candidates' % len(want))
    need(all(b.end.get(a) == int(r['end'], 16) and b.size[a] == int(r['bytes']) for a, r in old.items()), 'every extent is one whole .eh_frame function')
    s = json.loads((HERE / 'summary.json').read_text())
    need({k: s[k] for k in count(recorded)} == count(recorded), 'summary.json counts fees.tsv: %(functions)d functions, %(bytes)d bytes' % s['total_function_windows'])
    need(features.scan.SHA == s['target_sha256'], 'the target is node #115')
    match = {r['start'] for r in table(HERE / 'to-match.tsv')}
    need(match == {r['start'] for r in recorded if r['counted'] == 'yes' and not r['raw_equal']}, 'to-match.tsv holds every counted function without a window')
    missed = {int(r['start'], 16) for r in table(ROOT / 'research/work-items/RE-004-node115-fees-independent-review/missing.tsv')}
    need(missed <= set(old), 'every function of missing.tsv of the independent review has a decision')
    # Corruption controls: each changes one input and must change the answer
    import copy
    broken = copy.copy(b)
    broken.types = {a: () if a == 0x337dc30 else t for a, t in b.types.items()}
    changed = decide(broken, Facts(broken), result, {a: o for a, o in owners.items() if a != 0x337dc30}, hand())[0]
    need(changed.get(0x337dc30, ('',))[0] != 'fees' or changed[0x337dc30][2] != 'derive-text', 'control: without its derive text 0x337dc30 is not chosen by it')
    broken = copy.copy(b)
    broken.callees = type(b.callees)(set, {a: v - {0x3c1ae50} for a, v in b.callees.items()})
    need(any('0x44896f0' in x for x in decide(broken, Facts(broken), result, owners, hand())[1]), 'control: without the call to 0x3c1ae50 the decision on 0x44896f0 fails')
    broken = copy.copy(b)
    broken.slots = type(b.slots)(list, {a: [x + 8 for x in v] for a, v in b.slots.items()})
    shifted = Facts(broken)
    need(not shifted.expected.get(0x1f569e0, set()) & shifted.fees, 'control: with every vtable slot moved by 8 bytes 0x1f569e0 names no fees type')
    fewer = {a: r for a, r in hand().items() if a != 0x3c10000}
    need(table_of(decide(b, facts, result, owners, fewer)[0]).get(0x3c10000) != want[0x3c10000], 'control: without its row the decision on 0x3c10000 is missing')
    one = [dict(r, counted='no') if r['start'] == '0x44896f0' else r for r in recorded]
    need(count(one) != count(recorded), 'control: leaving 0x44896f0 out changes the total')
    text = ''.join((HERE / n).read_text() for n in ('rules.py', 'features.py', 'scan.py'))
    need('byte-windows' not in text, 'rules.py, features.py and scan.py do not open the registry')


def live():
    windows, index = registry()
    recorded = {int(r['start'], 16): r for r in table(HERE / 'fees.tsv')}
    now = {a: w['component'] + ('/' + w['dependency'] if w.get('dependency') else '') for a, w in windows.items()}
    print('owners that changed:', *('%#x %s -> %s' % (a, r['registry_owner'] or 'none', now.get(a, 'none')) for a, r in recorded.items()
                                    if r['registry_owner'] != now.get(a, '')))
    print('registered under fees but not counted here:', *('%#x' % a for a, o in now.items() if o == 'fees' and recorded.get(a, {}).get('counted') != 'yes'))
    print('counted but not registered:', *('%#x' % a for a, r in recorded.items() if r['counted'] == 'yes' and a not in now))


def main():
    mode = sys.argv[1] if len(sys.argv) == 2 else ''
    if mode not in ('--write', '--check', '--apply', '--live'):
        raise SystemExit(__doc__)
    if mode == '--live':
        return live()
    b = features.Binary()
    facts, result = Facts(b), rules.run(b, 'fees')
    if mode == '--check':
        return check(b, facts, result)
    s = write(b, facts, result, mode == '--write')
    print(json.dumps(s, indent=1))
    if mode == '--apply':
        progress(s)


if __name__ == '__main__':
    main()
