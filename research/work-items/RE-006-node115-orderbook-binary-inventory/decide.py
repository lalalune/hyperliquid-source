#!/usr/bin/env python3
"""Decide for every function of node #115 whether it belongs to orderbook. See README.md.

  decide.py --write    inventory.tsv, proposals.tsv, open.tsv and summary.json; owner and compare state are read from the registry
  decide.py --check    decide again from the binary, the published tables and the recorded registry columns; compare; corruption controls

Signs come from the binary and from published rulings, never from a registry owner, a label or a caller. A function without a sign keeps its owner on
main (`held`); one without a window whose only sign is what it calls is a `lead`. The node is read as data and never run. New code, MIT.
"""
import collections, csv, json, re, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'AGENTS.md').is_file())
W = ROOT / 'research/work-items'
sys.dont_write_bytecode = True
# scan.py, features.py and bodykeys.py are used as RE-001-node115-l1-shared-binary-inventory has them; they do not read the registry.
sys.path[:0] = [str(HERE), str(ROOT / 'tools'), str(W / 'RE-001-node115-l1-shared-binary-inventory')]
import bodykeys, features  # noqa: E402,E401
import ob_spec as spec  # noqa: E402

sys.path.insert(0, str(HERE))  # features.py puts its own folder first; the modules of this packet go before it

if Path(spec.__file__).resolve().parent != HERE:
    raise SystemExit('ob_spec.py of another packet was loaded')
csv.field_size_limit(1 << 30)
ME, RULES = 'orderbook', W / 'RE-001-node115-ownership-rules'
COLUMNS = 'start end bytes decision rule strength evidence near counted_by owner_on_main compare_state window'.split()
KEY = COLUMNS[:9]


def table(path):
    with Path(path).open() as f:
        return list(csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE))


def text(columns, rows):
    return '\t'.join(columns) + '\n' + ''.join('\t'.join(' '.join(str(v).split()) for v in r) + '\n' for r in rows)


def type_owners():
    """type -> (owner, strength, basis)"""
    out = {}
    for r in table(W / 'RE-001-node115-function-owners/type-owners.tsv'):
        owner = r['owner'].removeprefix('component:')
        out[r['type']] = owner, 'strong' if r['basis'] in ('file', 'reviewed') and r['type'] not in spec.PROBABLE else 'probable', 'type table, ' + r['basis']
    for r in table(RULES / 'types.tsv'):
        out[r['type']] = r['owner'], 'probable' if r['type'] in spec.PROBABLE else r['strength'], 'ownership rules, ' + r['step']
    return out | spec.OVERRIDE


def published():
    """start -> (owner, rule, strength, file, reason): the strong and probable answers of the ownership rules; a later table wins."""
    out = {}
    for name in ('effects.tsv', 'answers.tsv', 'answers-round-3.tsv'):
        for r in table(RULES / name):
            a = int(r['address'], 16)
            if r['strength'] == 'weak' or r.get('answer') == 'open' or r['owner_under_rules'] == 'undecided':
                out.pop(a, None)
            else:
                out[a] = r['owner_under_rules'], r['rule'], r['strength'], name, r.get('evidence') or r['reason']
    return out


def readings():
    """start -> (owner, reason): functions that RE-006-i3915-orderbook-function-inventory read by hand. Their basis is what they call: a lead."""
    folder = W / 'RE-006-i3915-orderbook-function-inventory'
    sys.path.insert(0, str(folder))
    import groups
    out = {int(r['start_va'], 16): (ME, 'set %s of RE-006-i3915-orderbook-function-inventory' % r['set']) for r in table(folder / 'inventory.tsv') if r['set'] in 'BC'}
    for r in table(W / 'RE-006-i3915-orderbook-ownership-inventory/read.tsv'):
        out[int(r['start'], 16)] = r['lead'], r['reason']
    out.update({int(a, 16): (owner, why) for owner, starts, _, why in groups.GROUPS for a in starts.split()})
    return out


def lists():
    """start -> components whose landed function list counts it"""
    out = collections.defaultdict(set)
    for name, path, column, value in spec.LISTS:
        for r in table(W / path):
            if not column or r[column] == value:
                out[int(r['start'], 16)].add(name)
    return out


class Decider:
    def __init__(self, b, owners):
        self.b, self.owners = b, owners
        self.type_owner, self.said, self.read, self.lists = type_owners(), published(), readings(), lists()
        self.types = {a: {t.split('::')[0] for t in v} for a, v in b.types.items()}
        self.known = set(self.type_owner) | set().union(*self.types.values())
        self.lea = {r.start: [x[2] for x in r.refs if x[1] == 'lea' and b.image.inside('.rodata', x[2], 16)] for r in b.rows}
        self.signs = {a: s for a in b.starts if (s := self.sign(a))}
        self.near_memo = {}
        # Exact sets of one-letter names count only where every named user is orderbook.
        for a in b.starts:
            if a not in self.signs and a not in self.said and (t := self.letters(a)) and self.near(a) == 'inside':
                self.signs[a] = ME, 'R1', 'probable', 'one-letter names of %s: %s; every named user is orderbook' % t
        self.near_memo = {}
        self.copies()

    # --- signs ---------------------------------------------------------------------------------------------------------------------
    def files(self, a):
        return {x[:2] for x in self.b.first_party(a) if not re.match(spec.UTILITY, x[0])}

    def key(self, a, k):
        """The body holds this name: whole, by address, or stored or compared in parts (bodykeys.py)."""
        im, kb = self.b.image, k.encode()
        if k in self.b.names[a]:
            return True
        for t in self.lea[a]:
            if im.read('.rodata', t, min(len(kb), 16)) == kb[:16] and (len(kb) <= 16 or im.read('.rodata', t, len(kb)) == kb):
                return True
        pieces = self.b.row[a].pieces
        return len(k) > 2 and bool(pieces) and ('b:' + k in pieces or 'c:' + k in pieces or bodykeys.covered(pieces, k))

    def letters(self, a):
        names = set(self.b.names[a])
        got = {n for n in names if len(n) == 1} - ({'i'} if 'in' in names else set()) - ({'T'} if 'Time' in names else set()) - ({'A'} if 'Address' in names else set())
        if not got or self.b.size[a] < 64 or any(len(n) > 4 and n[0].islower() for n in names):
            return None
        return next(((t, k) for t, k in spec.LETTERS if set(k.split()) == got), None)

    def of_type(self, names, how):
        """-> sign of the outer type, if the names agree on one owner"""
        owners = {self.type_owner[t][0] for t in names if t in self.type_owner}
        if len(owners) != 1 or any(t not in self.type_owner for t in names) and ME in owners or not owners & {ME} and any(t not in self.type_owner for t in names):
            return None
        owner, = owners
        if not owner or owner in ('undecided', 'ambiguous', 'none', '-'):
            return None
        strength = 'strong' if any(self.type_owner[t][1] == 'strong' for t in names) else 'probable'
        return owner, 'R1', strength, how + ' ' + ' '.join(sorted(names))

    def sign(self, a):
        """(owner, rule, strength, evidence) shown by the body itself, or None"""
        if self.types[a]:
            return self.of_type(self.types[a], 'derive text names')
        if a in spec.GLUE:
            return 'foundation/rust-core', 'R2', 'strong', spec.GLUE[a]
        for t, texts, most in spec.SHOWN:
            if self.b.size[a] <= most and all(any(self.b.image.read('.rodata', x, len(k)) == k for x in self.lea[a]) for k in texts):
                return self.type_owner[t][0], 'R1', 'probable', 'Debug body of %s: writes %s' % (t, ' '.join(k.decode().strip('\x0f') for k in texts))
        for t, keys in spec.LONG:
            if all(self.key(a, k) for k in keys.split()):
                owner, strength, _ = self.type_owner.get(t, (ME, 'probable', ''))
                return owner, 'R1', 'strong' if strength == 'strong' else 'probable', 'holds the names of %s: %s' % (t, keys)
        bare = self.known & set(self.b.names[a])
        if bare and (s := self.of_type(bare, 'passes the type name')) and (s[0] == ME or self.b.size[a] < 64):
            return s
        own = {x for x in self.files(a) if x[0].startswith(spec.FILES)}
        if own - spec.TRAVEL:
            return ME, 'R5a', 'probable', 'own source line ' + ' '.join('%s:%d' % x for x in sorted(own))

    def users(self, a):
        b = self.b
        return (b.callers.get(a, set()) | b.taken.get(a, set()) | b.slot_users.get(a, set())) - {a}

    def owner(self, a):
        return self.said[a][0] if a in self.said else self.signs[a][0] if a in self.signs else None

    def near(self, a):
        """Lead only. inside: every way up first meets orderbook; mixed; outside; many: more than 400 functions on the way."""
        if a not in self.near_memo:
            seen, queue, ours, other = {a}, [a], False, False
            while queue and len(seen) < 400:
                up = self.users(x := queue.pop())
                other |= not up and x != a or not up
                for c in up - seen:
                    seen.add(c)
                    o = self.owner(c) or ('foreign' if self.types[c] else None)
                    if o is None:
                        queue.append(c)
                    elif o == ME:
                        ours = True
                    else:
                        other = True
            self.near_memo[a] = 'many' if len(seen) >= 400 else 'inside' if ours and not other else 'mixed' if ours else 'outside'
        return self.near_memo[a]

    def shape(self, a):
        """What two equal bodies have in common: masked code, masked callees, names, types, texts and first-party lines."""
        b = self.b
        return (b.row[a].twin, tuple(sorted(b.row[c].twin for c in b.callees[a])), b.names[a], b.types[a], b.texts[a], tuple(sorted(b.first_party(a))), b.row[a].pieces)

    def copies(self):
        by, count = collections.defaultdict(set), collections.Counter(r.twin for r in self.b.rows)
        shown = {a: self.said.get(a, self.signs.get(a, ())) for a in self.said.keys() | self.signs.keys()}
        for a, s in shown.items():
            if a in self.b.size and self.b.size[a] >= 64 and count[self.b.row[a].twin] > 1:
                by[self.shape(a)].add((s[0], s[2], a))
        for a in self.b.starts:
            if a not in shown and count[self.b.row[a].twin] > 1 and self.b.size[a] >= 64 and (hit := by.get(self.shape(a))):
                if len({h[0] for h in hit}) == 1:
                    o, strength, first = min(hit, key=lambda h: (h[1] != 'strong', h[2]))
                    self.signs[a] = o, 'R1', 'probable', 'equal body of %#x: same masked code, callees, names, texts and lines' % first

    # --- decisions -----------------------------------------------------------------------------------------------------------------
    def decide(self, a):
        """-> decision, rule, strength, evidence"""
        main = self.owners.get(a, '')
        if a in self.said:
            o, rule, strength, name, why = self.said[a]
            return o if o == ME else 'other:' + o, rule, strength, '%s of the ownership rules: %s' % (name, why)
        if a in self.signs:
            o, rule, strength, why = self.signs[a]
            return o if o == ME else 'other:' + o, rule, strength, why
        if main == ME:
            return 'held', 'R7', 'weak', 'registered under orderbook; no type, name set, own line or ruling in the body'
        if not main and a in self.read:
            o, why = self.read[a]
            return 'lead' if o == ME else 'other:' + o, 'R6', 'weak', why
        used = (self.b.callees[a] | self.b.takes[a]) & self.mine
        lines = ' '.join('%s:%d' % x for x in sorted(self.files(a))[:3])
        if not main:
            return 'undecided', 'R7', 'weak', 'no window; uses %s; lines %s' % (' '.join('%#x' % x for x in sorted(used)[:3]), lines or 'none')
        return 'library', 'R2', 'weak', main + ' on main; no sign in the body'

    def table(self):
        b = self.b
        self.mine = {a for a in b.starts if self.owner(a) == ME or a not in self.said and a not in self.signs and self.owners.get(a) == ME}
        want = set(self.mine) | {a for a, o in self.owners.items() if o.split('/')[0] == ME} | {a for a in self.read if a not in self.owners}
        want |= {a for a in b.starts if a not in self.owners and ((b.callees[a] | b.takes[a]) & self.mine or any(f.startswith(('l1/src/books.rs',) + spec.FILES) for f, _ in self.files(a)))}
        return [['%#x' % a, '%#x' % b.end[a], str(b.size[a]), *(' '.join(x.split()) for x in self.decide(a)), self.near(a), ' '.join(sorted(self.lists.get(a, ())))] for a in sorted(want)]


# --- registry and tables -----------------------------------------------------------------------------------------------------------------
def registry():
    """start -> (owner, compare state, window id, end, where its open fields are) as tools/byte_progress.py computes them, without data windows."""
    import byte_progress
    components = json.loads((ROOT / 'research/components.json').read_text())['components']
    load, data = byte_progress.load_registry, 'research/data-windows.json'
    byte_progress.load_registry = lambda root, path: {'evidence_sha256': {}, 'targets': {}} if str(path) == data else load(root, path)
    try:
        doc = byte_progress.load_coverage(str(ROOT), 'research/byte-windows.json', components)
    finally:
        byte_progress.load_registry = load

    out = {}
    for w in doc['windows'] + doc.get('extent_mismatches', []):
        if w.get('target') == 'node115':
            state = 'raw-equal' if w['raw_equal'] else 'relocation-qualified' if w['relocation_qualified'] else 'other-extent' if w.get('comparison_mode') == 'extent-mismatch' else 'unmatched'
            out[w['start']] = w['component'] + ('/' + w['dependency'] if w.get('dependency') else ''), state, w['id'], w['end'], \
                (w['relocations'], w['raw_difference_offsets']) if state in ('relocation-qualified', 'unmatched') and w.get('relocations') else None
    return out


def opened(reg, starts):
    """start -> [(offset, width, kind, symbol)]: relocations of the compiled body whose bytes are not those of #115"""
    files, out = {}, {}
    for a in starts:
        if a not in reg or not reg[a][4]:
            continue
        ref, wrong = reg[a][4][0], set(reg[a][4][1])
        if ref['path'] not in files:
            files[ref['path']] = json.loads((ROOT / ref['path']).read_text())
        value = files[ref['path']]
        for k in ref['pointer']:
            value = value[k]
        rows = [value] if isinstance(value, dict) else value
        out[a] = [(r['offset'], r.get('width', 4), str(r.get('kind', r.get('type', ''))), str(r.get('symbol', r.get('name', '')))) for r in rows if wrong & set(range(r['offset'], r['offset'] + r.get('width', 4)))]
    return out


def counted(r):
    """The function list: shown to be orderbook, held (registered here without a sign), or a lead without a window; never what a landed list of another
    component counts already."""
    return r['decision'] in (ME, 'held', 'lead') and not r['counted_by']


def proposals(rows):
    """Owner changes that a strong or probable sign asks for. Nothing is moved by this packet."""
    for r in rows:
        main, to = r['owner_on_main'], ME if r['decision'] in (ME, 'held') else r['decision'].removeprefix('other:')
        if r['counted_by'] and main == ME and to == ME:
            to = r['counted_by']
        if main and main != to and ME in (main, to) and (r['strength'] != 'weak' or r['counted_by']):
            yield [r['start'], r['bytes'], main, to, r['counted_by'], r['rule'], r['strength'], r['compare_state'], r['evidence'][:300]]


def outputs(rows):
    want = [r for r in rows if counted(r) and r['compare_state'] != 'raw-equal']
    cols = 'start end bytes decision strength compare_state window near evidence'.split()
    return {'proposals.tsv': text('start bytes owner_on_main proposed counted_by rule strength compare_state evidence'.split(), proposals(rows)),
            'open.tsv': text(cols, [[r[c] for c in cols] for r in sorted(want, key=lambda r: (-int(r['bytes']), r['start']))])}


def summarize(rows):
    size = lambda s: {'functions': len(s), 'bytes': sum(int(r['bytes']) for r in s)}  # noqa: E731
    by = lambda s, k: {v: size([r for r in s if r[k] == v]) for v in sorted({r[k] for r in s})}  # noqa: E731
    mine = [r for r in rows if counted(r)]
    moved = [dict(pair=p[2] + ' -> ' + p[3], bytes=p[1]) for p in proposals(rows)]
    return {'target_sha256': features.scan.SHA, 'issue': 3915, 'examined': len(rows), 'list': size(mine), 'by_decision': by(mine, 'decision'), 'by_strength': by(mine, 'strength'), 'by_rule': by(mine, 'rule'),
            'by_state': by(mine, 'compare_state'), 'held_by_near': by([r for r in mine if r['decision'] == 'held'], 'near'), 'registered_under_orderbook': size([r for r in rows if r['owner_on_main'] == ME]),
            'signed_but_counted_by_another_list': by([r for r in rows if r['decision'] in (ME, 'held') and r['counted_by']], 'counted_by'),
            'undecided_without_a_window': size([r for r in rows if r['decision'] == 'undecided' and not r['counted_by']]),
            'undecided_but_counted_by_another_list': by([r for r in rows if r['decision'] == 'undecided' and r['counted_by']], 'counted_by'), 'proposals': by(moved, 'pair')}


def write(reg=None):
    import subprocess
    reg = reg or registry()
    b = features.Binary()
    d = Decider(b, {a: v[0] for a, v in reg.items()})
    rows = []
    for r in d.table():
        o = reg.get(int(r[0], 16), ('', 'none', '', int(r[1], 16)))
        if o[3] != int(r[1], 16):
            raise SystemExit('window of another extent at ' + r[0])
        rows.append(r + [o[0], o[1], o[2]])
    (HERE / 'inventory.tsv').write_text(text(COLUMNS, rows))
    rows = table(HERE / 'inventory.tsv')
    for name, t in outputs(rows).items():
        (HERE / name).write_text(t)
    head = subprocess.run(['git', 'rev-parse', 'HEAD'], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    s = {'registry_commit': head} | summarize(rows)
    (HERE / 'summary.json').write_text(json.dumps(s, indent=1, sort_keys=True) + '\n')
    print(json.dumps(s, indent=1, sort_keys=True))


if __name__ == '__main__':
    if sys.argv[1:] == ['--write']:
        write()
    elif sys.argv[1:] == ['--check']:
        import ob_checks
        ob_checks.decisions()
    else:
        raise SystemExit(__doc__)
