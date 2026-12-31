#!/usr/bin/env python3
"""Function list of component exchange (issue #3919) of node #115, decided from the binary. See README.md.

  exchange_inventory.py --write   decide every candidate with the registry as it is now, write the tables (then run bar.py --write)
  exchange_inventory.py --check   decide again from the binary and the owners recorded in inventory.tsv, compare, run the corruption controls
  exchange_inventory.py --live    report what the registry changed since --write (never fails)

Rules: RE-001-node115-ownership-rules (R1 to R7, T1 to T4). The scan of all functions, the names, Locations and callers are features.py and scan.py of
RE-001-node115-l1-shared-binary-inventory; they do not read the registry. The registry gives only the owner and compare state shown in the tables, and
the functions registered under exchange that no rule finds (R7, counted as weak). The node is read as data and never run. New code, MIT.
"""
import collections, csv, json, os, re, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'AGENTS.md').is_file())
W = ROOT / 'research/work-items'
SHARED = W / 'RE-001-node115-l1-shared-binary-inventory'
sys.dont_write_bytecode = True
sys.path[:0] = [str(HERE), str(SHARED), str(ROOT / 'tools')]
import features  # noqa: E402
import l1_shared_inventory as base  # noqa: E402  registry(), states(), table(), text(), patterns()

table, text, owner_of = base.table, base.text, base.owner_of
OWNERS, RULES = W / 'RE-001-node115-function-owners', W / 'RE-001-node115-ownership-rules'
EARLIER = W / 'RE-010-i3919-exchange-owned-inventory'
ME, HOME = 'exchange', 'l1/src/exchange/'
COLUMNS = 'start bytes decision rule strength found_by evidence lead owner_on_main compare_state'.split()
STRONG_BASIS = ('reviewed', 'file', 'path', 'payload')  # T4
KEYS_ONLY = {'UserState', 'UserStates', 'User', 'Token', 'Signature'}  # several types share the name: never decided by the name
FIRST = re.compile(r'(?:base|db|evm_rpc|global_constants|info_server|l1|net_utils|node)/src/')
# Rules of the earlier list that rest on the body (its rules 8, 10, 11, 14 and 15). Its caller rules 12, 13 and 16 are leads here (R6).
BODY_STATES = {'owned-derived-visitor': ('R1', 'strong'), 'owned-shared-message': ('R1', 'probable'), 'owned-domain-message': ('R1', 'probable'),
               'owned-generic-instance': ('R5a', 'probable'), 'owned-copy-instance': ('R5a', 'probable')}
# Field and variant sets that no derive text of the type stands beside: read from the FIELDS or VARIANTS table that a function passes with the type name
# (Annotation, Hint, OutcomeSubDeployerActionVariant), or from the field names of the visitors that only the readers of `struct Exchange` call.
HAND_SETS = {
    'Exchange': ('agent_tracker', 'allowed_liquidators', 'begin_block_logic_guard', 'evm_enabled', 'book_empty_user_states_pruning_guard', 'funding_distribute_guard'),
    'Hint': ('dateTime', 'date', 'string', 'shortString', 'hlPerp', 'uInt', 'uDecimal'),
    'OutcomeSubDeployerActionVariant': ('registerAndAssociateNamedOutcomeFromTemplate', 'registerQuestionFromTemplate', 'registerStandaloneOutcomeFromTemplate', 'settleOutcome', 'settleQuestion'),
    'UserAbstraction': ('default', 'dexAbstraction', 'disabled', 'portfolioMargin', 'unifiedAccount'),  # RE-010-i3912-action-wire-compiled-instances-a
    'Annotation': ('l', 'c', 'd', 'n', 'k'),
}
hexes = lambda s, n=4: ' '.join('%#x' % x for x in sorted(s)[:n]) + (' and %d more' % (len(s) - n) if len(s) > n else '')  # noqa: E731


def type_owners():
    """type -> (owner, strength): the type table, corrected by types.tsv of the ownership rules."""
    out = {r['type']: (r['owner'].removeprefix('component:'), 'strong' if r['basis'] in STRONG_BASIS else 'probable') for r in table(OWNERS / 'type-owners.tsv')}
    out |= {r['type']: (r['owner'], r['strength']) for r in table(RULES / 'types.tsv')}
    return {t: o for t, o in out.items() if t not in KEYS_ONLY}


def rulings():
    """start -> (owner, rule, strength, lead, source). Answers of the shared rules; the later file wins."""
    out = {}
    for name, key in (('effects', 'effects.tsv'), ('answers', 'answers.tsv'), ('answers-round-3', 'answers-round-3.tsv')):
        for r in table(RULES / key):
            out[int(r['address'], 16)] = (r['owner_under_rules'], r['rule'], r['strength'], r.get('lead', '-'), key, r.get('evidence') or r.get('reason', ''))
    return out


def review():
    """start -> row of review.tsv: single answers of the review of this list, each read in the body or taken from the list of another component."""
    return {int(r['start'], 16): r for r in table(HERE / 'review.tsv')}


def states(windows, index):
    """The verdict of tools/byte_progress.py on these windows, as base.states() does it, but with a scratch file of this process: the shared one is
    overwritten when two inventories run at the same time."""
    import byte_progress

    def paths(v):
        for x in v.values() if isinstance(v, dict) else v if isinstance(v, list) else ():
            yield from paths(x)
        if isinstance(v, str) and v in index['evidence_sha256']:
            yield v
    wanted = {p for w in windows for p in paths({k: v for k, v in w.items() if k != 'prior_candidate'})}
    small = {k: v for k, v in index.items() if k not in ('windows', 'shards', 'data_windows', 'evidence_sha256')}
    small.update(windows=windows, evidence_sha256={p: index['evidence_sha256'][p] for p in sorted(wanted)})
    (ROOT / 'work').mkdir(exist_ok=True)
    path = ROOT / ('work/exchange-binary-inventory-%d.json' % os.getpid())
    path.write_text(json.dumps(small, sort_keys=True))
    components = json.loads((ROOT / 'research/components.json').read_text())
    components = components if isinstance(components, list) else components['components']
    full, empty = byte_progress.load_registry, {'schema_version': 1, 'windows': [], 'data_windows': [], 'evidence_sha256': {}, 'targets': {}}
    byte_progress.load_registry = lambda root, p='': full(root, p) if 'data-windows' not in str(p) else empty
    try:
        rows = byte_progress.load_coverage(ROOT, str(path.relative_to(ROOT)), components)['windows']
    finally:
        byte_progress.load_registry = full
        path.unlink()
    return {r['start']: 'raw-equal' if r['raw_equal'] else 'relocation-qualified' if r['relocation_qualified'] else 'unmatched' for r in rows}


# ---- key sets of types ------------------------------------------------------------------------------------------------------------------------

def key_sets(types, names):
    """type -> its field names, read from the functions whose derive text names this type alone: the names that at least 40 % of them hold and that no
    longer name of the set explains. Names of one letter that begin a longer name of the set are left out: a byte-by-byte compare shows them too."""
    by = collections.defaultdict(list)
    for a, ts in types.items():
        if len(ts) == 1:
            by[next(iter(ts))].append(a)
    out = {}
    for t, fs in by.items():
        if len(fs) < 6:
            continue
        seen = collections.Counter(n for a in fs for n in set(names.get(a, ())) if not re.match(r'[A-Z][a-z]', n))
        got = {n for n, k in seen.items() if k >= max(4, 0.4 * len(fs))}
        got = {n for n in got if not any(n != m and n in m and (len(n) > 2 or m.startswith(n)) for m in got)}
        if len(got) >= 2:
            out[t] = tuple(sorted(got))
    return out


class Facts(base.Facts):
    """Types, keys and own lines of every function. base.Facts.key() finds a field name also when it is stored or compared in parts."""

    def __init__(self, b):
        super().__init__(b, keys={})
        self.owner = type_owners()
        self.types = {a: v for a, v in self.derive.items() if v}
        self.sets = {t: v for t, v in key_sets(self.types, b.names).items() if len(v) > 2} | HAND_SETS
        self.travel = {(r['file'], int(r['line'])) for r in table(RULES / 'travelling-lines.tsv')}
        self.patterns = base.patterns()
        components = json.loads((ROOT / 'research/components.json').read_text())
        components = components if isinstance(components, list) else components['components']
        deps = {c['id']: set(c.get('depends_on') or ()) for c in components}
        self.below = {'foundation'}
        while new := {d for c in self.below | {ME} for d in deps.get(c, ())} - self.below:
            self.below |= new
        self.by_name = collections.defaultdict(set)  # field name -> types
        for t, ks in self.sets.items():
            for k in ks:
                self.by_name[k].add(t)

    def lines(self, a):
        """Own first-party lines that stay at home: component -> [file:line]."""
        out = collections.defaultdict(list)
        for x in self.b.locations[a]:
            if FIRST.match(x[0]) and (x[0], x[1]) not in self.travel:
                out[base.component(x[0], self.patterns) or x[0].partition('/')[0]].append('%s:%d' % x[:2])
        return out

    def by_keys(self, a):
        """The type whose whole field set the function holds, if one type explains the most names: (type, fields)."""
        names = set(self.b.names[a]) | set(self.b.row[a].inline)
        near = {t for n in names for t in self.by_name.get(n, ())} | {t for n in names if len(n) > 3 for k, ts in self.by_name.items() if n in k for t in ts}
        held = {t: sum((k in names) if len(k) < 2 else self.key(a, k) for k in self.sets[t]) for t in near}
        # A writer may hand a field to another function: of six or more names, seven of ten are enough.
        full = [(n, t) for t, n in held.items() if n == len(self.sets[t]) or len(self.sets[t]) > 5 and n >= 0.7 * len(self.sets[t])]
        if not full:
            return None
        top = max(n for n, _ in full)
        best = [t for n, t in full if n == top]
        letters = {n for n in names if len(n) == 1 and n.isalpha()}
        # Short sets of letters match by chance: then every letter of the function must belong to the set.
        best = [t for t in best if sum(len(k) > 1 for k in self.sets[t]) >= 2 or letters <= set(self.sets[t]) | {'i', 'T'}]
        return best, top

    def owners_of(self, types):
        return {self.owner[t][0] if t in self.owner else 'unknown type ' + t for t in types}


def decide(b, facts, owners, ruled, earlier, leads, read=None):
    """start -> (decision, rule, strength, found by, evidence, lead). `owners`: start -> 'component' or 'component/dependency'."""
    out, read = {}, review() if read is None else read
    said = lambda s: ' '.join(str(s).split())[:400]  # noqa: E731
    name = lambda o: 'owned' if o == ME else 'other:' + o  # noqa: E731
    mine = lambda a: owners.get(a, '').split('/')[0] == ME  # noqa: E731

    def evidence(a):
        """The first rule that shows an owner: (owner, rule, strength, how, evidence) or None."""
        if a in read and read[a]['strength'] != 'weak':
            r = read[a]
            return r['owner'], r['rule'], r['strength'], 'review', '%s (%s)' % (r['evidence'], r['source'])
        if a in ruled and ruled[a][0] not in ('undecided', 'none', '-') and ruled[a][2] in ('strong', 'probable'):
            o, rule, strength, _, file, why = ruled[a]
            return o, rule, strength, 'shared-rules', '%s: %s' % (file, why)
        types = facts.types.get(a, set()) - KEYS_ONLY
        if types:
            who = facts.owners_of(types)
            if len(who) == 1 and (o := next(iter(who))) != 'undecided' and not o.startswith('unknown'):
                return o, 'R1', 'strong' if all(facts.owner[t][1] == 'strong' for t in types) else 'probable', 'derive-text', 'derive text names ' + ' '.join(sorted(types))
        lines = facts.lines(a)
        if set(lines) == {ME}:
            return ME, 'R5a', 'strong', 'location', ' '.join(lines[ME])
        if ME in lines and set(lines) <= facts.below | {ME, 'l1-shared', 'dex-registry'}:
            rest = sorted(set(lines) - {ME})
            return ME, 'R5a', 'probable', 'location', '%s beside inlined lines of %s' % (' '.join(lines[ME]), ' '.join(rest))
        if a in earlier and earlier[a]['state'] in BODY_STATES:
            rule, strength = BODY_STATES[earlier[a]['state']]
            return ME, rule, strength, 'earlier-list', earlier[a]['state'] + ': ' + earlier[a]['type_owner_evidence']
        if not types and a not in read and (k := facts.by_keys(a)):
            who = facts.owners_of(k[0])
            if len(who) == 1 and (o := next(iter(who))) != 'undecided' and not o.startswith('unknown') and (o == ME or mine(a) or a not in owners):
                sure = all(facts.owner[t][1] == 'strong' for t in k[0]) and sum(len(x) > 1 for x in facts.sets[k[0][0]]) >= 3
                return o, 'R1', 'strong' if sure else 'probable', 'keys', 'holds the field names of %s: %s' % (' or '.join(sorted(k[0])), ' '.join(facts.sets[k[0][0]]))
        # A word such as Question or Broadcaster can be a variant of another enum: only a short function registered here may rest on one word.
        two = r'[A-Z][a-z]' if mine(a) and b.size[a] <= 64 else r'[A-Z][a-z0-9]+[A-Z]'
        bare = {t for t in b.names[a] if t in facts.owner and re.match(two, t) and len(t) > 4}
        outside = a in owners and not mine(a) and ('/' in owners[a] or owners[a] == 'foundation') and b.size[a] > 64  # library code that hands a name on
        if not types and bare and not outside and len(who := facts.owners_of(bare)) == 1 and who == {ME}:
            return ME, 'R1', 'probable', 'type-name', 'passes the type name ' + ' '.join(sorted(bare))
        if len(lines) == 1:
            return next(iter(lines)), 'R5a', 'probable', 'location', ' '.join(next(iter(lines.values())))
        return None
    for a in b.starts:
        e = evidence(a)
        if e and (e[0].split('/')[0] == ME or mine(a)):
            out[a] = (name(e[0]), e[1], e[2], e[3], said(e[4]), '-')
        elif owners.get(a) == ME:
            r = ruled.get(a)
            types = facts.types.get(a, ())
            why = 'registered under exchange; the body shows no owner by the rules' + (': derive text names ' + ' '.join(sorted(types)) if types else '')
            if r:
                why += '; %s: %s' % (r[4], r[5])
            out[a] = ('held', 'R7', 'weak', 'registered', said(why), said(r[3]) if r else '-')
        elif mine(a):
            out[a] = ('library', 'R2', 'weak', 'tagged-on-main', 'dependency row of exchange; no type, key set or line of exchange', '-')
    # Without a window: published leads, then every function that only functions of the list reach, then the other functions that use an owned one
    for a, why in leads.items():
        if a not in out and a not in owners and a in b.end:
            out[a] = ('undecided', 'R7', 'weak', 'published-lead', said(why), ME)
    up = lambda a: b.callers[a] | b.taken[a] | b.slot_users.get(a, set())  # noqa: E731
    listed = {a for a, v in out.items() if v[0] in ('owned', 'held') or v[5] == ME}
    todo = {c for a in listed for c in b.callees[a] | b.takes[a]}
    while todo:
        a = min(todo)
        todo.discard(a)
        if a in out or a in owners or not up(a) or not up(a) <= listed:
            continue
        e = evidence(a)
        out[a] = (name(e[0]), e[1], e[2], e[3], said(e[4]), '-') if e else ('undecided', 'R7', 'weak', 'reached-only', 'no window; reached only from ' + hexes(up(a)), ME)
        listed.add(a)
        todo |= b.callees[a] | b.takes[a]
    owned = {a for a, v in out.items() if v[0] == 'owned'}
    for a in b.starts:
        if a not in out and a not in owners and (b.callees[a] | b.takes[a]) & owned:
            e = evidence(a)
            how = 'no window; uses the owned ' + hexes((b.callees[a] | b.takes[a]) & owned, 2)
            out[a] = (name(e[0]), e[1], e[2], e[3], said(how + '; ' + e[4]), '-') if e else ('undecided', 'R7', 'weak', 'user', how, '-')
    return out


def published_leads(b_end):
    """Functions without a window that a published list gives to exchange by callers, place or order (R5, R6: leads)."""
    out = {}
    for r in table(W / 'RE-001-node115-open-lead-rulings/rulings.tsv'):
        if ME in (r['owner'], r['candidate']):
            out[int(r['address'], 16)] = 'RE-001-node115-open-lead-rulings: %s %s' % (r['strength'], r['basis'])
    for r in base.owner_table():
        if r['owner'] == 'component:' + ME:
            out.setdefault(int(r['start_va'], 16), 'RE-001-node115-function-owners: %s %s, %s' % (r['class'], r['rule'], r['evidence']))
    for a, r in earlier_list().items():
        if r['state'].startswith('owned'):
            out[a] = 'RE-010-i3919-exchange-owned-inventory: %s: %s' % (r['state'], r['type_owner_evidence'])
    for a, r in rulings().items():
        if r[3] == ME:
            out.setdefault(a, r[4] + ': lead exchange: ' + r[5])
    for a, r in review().items():
        if r['owner'] == 'undecided':
            out.setdefault(a, 'review.tsv: %s (%s)' % (r['evidence'], r['source']))
    return {a: v for a, v in out.items() if a in b_end}


def earlier_list():
    return {int(r['start'], 16): r for r in table(EARLIER / 'inventory.tsv')}


# ---- tables ---------------------------------------------------------------------------------------------------------------------------------

MATCHED = ('raw-equal', 'relocation-qualified')


def rows_of():
    return table(HERE / 'inventory.tsv')


def listed(r):
    """On the list of the gate: owned by evidence, or registered under exchange with nothing in the body that shows an owner."""
    return r['decision'] in ('owned', 'held')


def moves(rows):
    """Owner changes that strong or probable evidence asks for. This packet makes none."""
    for r in rows:
        o, d = r['owner_on_main'], r['decision']
        to = ME if d == 'owned' else d.partition(':')[2]
        if o and to and o != to and r['strength'] != 'weak' and (d == 'owned' or o == ME):
            yield [r['start'], r['bytes'], o, to, r['rule'], r['strength'], r['evidence']]


def tables(rows):
    pick = lambda want, cols: text(cols, [[r[c] for c in cols] for r in rows if want(r)])  # noqa: E731
    return {'open.tsv': pick(lambda r: listed(r) and r['compare_state'] not in MATCHED, 'start bytes decision rule strength compare_state evidence'.split()),
            'moves.tsv': text('start bytes owner_on_main proposed rule strength evidence'.split(), moves(rows)),
            'undecided.tsv': pick(lambda r: r['decision'] == 'undecided', 'start bytes found_by lead evidence'.split())}


def tally(rows, key):
    out = {}
    for r in rows:
        x = out.setdefault(r[key] or 'none', {'functions': 0, 'bytes': 0})
        x['functions'] += 1
        x['bytes'] += int(r['bytes'])
    return dict(sorted(out.items()))


def summarize(rows):
    size = lambda s: {'functions': len(s), 'bytes': sum(int(r['bytes']) for r in s)}  # noqa: E731
    mine = [r for r in rows if listed(r)]
    return {'candidates': len(rows), 'listed': size(mine), 'listed_by_strength': tally(mine, 'strength'), 'listed_by_rule': tally(mine, 'rule'),
            'listed_by_state': tally(mine, 'compare_state'), 'listed_by_owner_on_main': tally(mine, 'owner_on_main'),
            'undecided': tally([r for r in rows if r['decision'] == 'undecided'], 'found_by'),
            'undecided_with_lead_exchange': size([r for r in rows if r['decision'] == 'undecided' and r['lead'] == ME]),
            'moves': {k: v for k, v in tally([dict(bytes=m[1], pair=m[2] + ' -> ' + m[3]) for m in moves(rows)], 'pair').items()}}


def write():
    b = features.Binary()
    facts = Facts(b)
    windows, index = base.registry()
    owners = {a: owner_of(w) for a, w in windows.items()}
    out = decide(b, facts, owners, rulings(), earlier_list(), published_leads(b.end))
    mine = [windows[a] for a in out if a in windows]
    if wrong := [hex(w['start']) for w in mine if w['end'] != b.end[w['start']]]:
        raise SystemExit('not one whole function: ' + ' '.join(wrong))
    state = states(mine, index)
    rows = [['%#x' % a, b.size[a], *out[a], owners.get(a, ''), state.get(a, 'none')] for a in sorted(out)]
    (HERE / 'inventory.tsv').write_text(text(COLUMNS, rows))
    rows = rows_of()
    for n, t in tables(rows).items():
        (HERE / n).write_text(t)
    # The owners outside the table that the decision needs: functions beside listed ones that have a window of another owner
    near = {}
    while True:
        again = decide(b, facts, {a: o for a, o in owners.items() if a in out or a in near}, rulings(), earlier_list(), published_leads(b.end))
        if not (more := (set(again) - set(out)) & set(owners)):  # and what only they reach
            break
        # First those that look like exchange on their own; most of the others are only their callers
        near |= {a: owners[a] for a in {a for a in more if again[a][3] not in ('user', 'reached-only')} or more}
    if again != out:
        raise SystemExit('the decision depends on an owner outside the tables')
    (HERE / 'registered-near.tsv').write_text(text('start bytes owner_on_main'.split(), [['%#x' % a, b.size[a], near[a]] for a in sorted(near)]))
    head = subprocess.run(['git', 'rev-parse', 'HEAD'], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    s = {'target_sha256': features.scan.SHA, 'issue': 3919, 'component': ME, 'registry_commit': head, 'functions_in_text': len(b.starts), **summarize(rows)}
    (HERE / 'summary.json').write_text(json.dumps(s, indent=1, sort_keys=True) + '\n')
    print(json.dumps(s, indent=1, sort_keys=True))


def live():
    now = {'%#x' % a: owner_of(w) for a, w in base.registry()[0].items()}
    rows = rows_of()
    print('owner changed:', *('%s %s -> %s;' % (r['start'], r['owner_on_main'] or 'none', now.get(r['start'], 'none')) for r in rows if r['owner_on_main'] != now.get(r['start'], '')))
    print('registered under exchange, not in the table:', *(a for a, o in now.items() if o == ME and a not in {r['start'] for r in rows}))
    print('listed, still without a window:', *(r['start'] for r in rows if listed(r) and r['start'] not in now))


if __name__ == '__main__':
    if sys.argv[1:] == ['--check']:
        import exchange_checks
        exchange_checks.inventory()
    elif sys.argv[1:] in (['--write'], ['--live']):
        {'--write': write, '--live': live}[sys.argv[1]]()
    else:
        raise SystemExit(__doc__)
