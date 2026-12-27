"""Choose candidate functions per component from features.Binary and spec.SPEC. This file does not import or read the registry."""
import bisect, collections, csv, re
from pathlib import Path
from spec import SPEC, UTILITY

HERE = Path(__file__).resolve().parent
RULES = {  # rule: (tier, meaning)
    'location': ('own', 'every first-party panic Location outside utility files is in a file of the component'),
    'type': ('own', 'a derive text names a type of the component (its roots, and the types the binary shows only inside them)'),
    'type-name': ('own', 'passes the bare name of a type of the component as a string, as newtype and Debug code does, and has no foreign evidence'),
    'anchor': ('own', 'a packet shows what this function does (anchors.tsv)'),
    'name': ('own', 'uses a literal name of the component that no function with evidence for something else uses'),
    'reached-only': ('inside', 'names nothing itself; every path up the call graph ends in `own` functions first'),
    'name-shared': ('lead', 'uses a literal name of the component, but the name also occurs with a shared type, or most names it uses belong to other types'),
    'own-names': ('inside', 'uses two or more names that occur in `own` functions and in no function with evidence for something else'),
    'location-mixed': ('lead', 'holds a Location of the component beside Locations of other components, as after inlining'),
    'type-shared': ('lead', 'names a type that the component shares with another one, or an own type beside a foreign one'),
    'caller': ('lead', 'calls a `location` or `anchor` function directly, or through a forwarding function smaller than the callee'),
    'callee': ('lead', 'called directly by a `location` or `anchor` function, has no foreign evidence and at most eight callers'),
    'twin': ('lead', 'same bytes outside operand fields as an `own` or `inside` function; 64 bytes or more, at most twelve such copies in the binary'),
    'unit': ('lead', 'lies between two `own` functions at most 40 functions apart, with no foreign evidence between them'),
}
TIERS = ('own', 'inside', 'lead')


def anchors(component):
    with (HERE / 'anchors.tsv').open() as f:
        return {int(r['start'], 16): r for r in csv.DictReader(f, delimiter='\t') if r['component'] == component}


def containers(b):
    """Type -> the types named by the nearest callers that name a type. Decoders of T call decoders of the fields of T."""
    if hasattr(b, 'held'):
        return b.held
    named = {a: {t.split('::')[0] for t in v} for a, v in b.types.items() if v and b.size[a] > 64}
    b.held = collections.defaultdict(set)
    for a, types in named.items():
        seen, queue = {a}, [a]
        while queue and len(seen) < 400:
            for c in b.callers[queue.pop()]:
                if c not in seen:
                    seen.add(c)
                    if c in named:
                        for t in types:
                            b.held[t] |= named[c] - {t}
                    else:
                        queue.append(c)
    return b.held


def own_types(b, spec, everything):
    held, own = containers(b), set(spec['roots'])
    if 'pattern' in spec:
        own |= {t for t in everything if re.fullmatch(spec['pattern'], t)}
    # Types named by another component's spec stay with it.
    elsewhere = {t for s in SPEC.values() if s is not spec for t in s['roots']} | set(spec['shared'])
    neutral = set(spec.get('neutral', ()))
    while True:
        new = {t for t in everything - own - elsewhere - neutral if held[t] & own and held[t] <= own | neutral}
        if not new:
            return own
        own |= new


class Result:
    pass


def run(b, component, drop=()):
    spec, r = SPEC[component], Result()
    everything = {t.split('::')[0] for v in b.types.values() for t in v}
    r.types = own_types(b, spec, everything)
    r.missing_roots = sorted((set(spec['roots']) | set(spec['shared'])) - everything)
    shared = set(spec['shared'])
    mine = lambda p: any(p.startswith(f) for f in spec['files'])  # noqa: E731
    known = {a: v for a, v in anchors(component).items() if a not in drop}
    why = collections.defaultdict(dict)
    foreign, evidence = set(), set()
    for a in b.starts:
        files = {x[0] for x in b.first_party(a) if not re.match(UTILITY, x[0])}
        own_files, other_files = {p for p in files if mine(p)}, {p for p in files if not mine(p)}
        types = {t.split('::')[0] for t in b.types[a]}
        own, other = types & r.types, types - r.types - shared
        if other_files or other:
            foreign.add(a)
        if own_files:
            text = ' '.join('%s:%d' % x[:2] for x in b.locations[a] if mine(x[0]))
            why[a]['location-mixed' if other_files or other else 'location'] = text
        if own:
            beside = sorted(other | other_files)
            why[a]['type-shared' if beside else 'type'] = ' '.join(sorted(own)) + (' beside ' + ' '.join(beside) if beside else '')
        elif types & shared:
            why[a]['type-shared'] = ' '.join(sorted(types & shared))
        if a in known:
            why[a]['anchor'] = known[a]['what it does'] + ' (' + known[a]['packet that shows it'] + ')'
    is_own = lambda a: any(RULES[k][0] == 'own' for k in why.get(a, ()))  # noqa: E731
    foreign -= {a for a in foreign if is_own(a)}
    for a in b.starts:
        found = r.types.intersection(b.names[a])
        if found and a not in foreign and a not in why:
            foreign_names = everything.intersection(b.names[a]) - r.types - shared
            why[a]['type-name' if len(found) >= len(foreign_names) else 'name-shared'] = ' '.join(sorted(found)[:6])
    # Names
    users = collections.defaultdict(set)
    for a, names in b.names.items():
        for n in names:
            if 6 <= len(n) <= 40:
                users[n].add(a)
    r.names_used, r.names_dropped = {}, {}
    typed = {a: {t.split('::')[0] for t in v} for a, v in b.types.items() if v}
    home = {n: set().union(*(typed[a] for a in s if a in typed)) for n, s in users.items()}

    def mostly_foreign(a):
        names = [home[n] for n in b.names[a] if home.get(n)]
        if len(everything.intersection(b.names[a]) - r.types - shared) > max(1, len(r.types.intersection(b.names[a]))):
            return True
        return sum(not t & r.types for t in names) > sum(bool(t & r.types) for t in names)
    pattern = re.compile('|'.join('(?:%s)' % n for n in spec['names']))
    for n in sorted(users):
        if pattern.fullmatch(n):
            bad = users[n] & foreign
            (r.names_dropped if bad else r.names_used)[n] = len(bad) or len(users[n])
            if not bad:
                also = any('type-shared' in why.get(a, ()) for a in users[n])
                for a in users[n]:
                    why[a].setdefault('name-shared' if also or mostly_foreign(a) else 'name', n)
    for v in why.values():
        if 'name' in v:
            v.pop('name-shared', None)
    own = {a for a in list(why) if is_own(a)}
    exclusive = {n for n, s in users.items() if s & own and not s & foreign}
    count = collections.defaultdict(list)
    for n in exclusive:
        for a in users[n] - own - foreign:
            count[a].append(n)
    for a, names in count.items():
        if len(names) >= 2 and not mostly_foreign(a):
            why[a]['own-names'] = ' '.join(sorted(names)[:6])
    # Functions reached from own functions only
    up = lambda a: b.callers[a] | b.taken[a] | b.slot_users.get(a, set())  # noqa: E731
    state = {}
    own = {a for a in list(why) if is_own(a)}

    def only(a):
        seen, queue, hit = {a}, [a], set()
        while queue:
            x = queue.pop()
            if not up(x) or (b.slots.get(x) and not b.slot_users.get(x)):
                return None
            for c in up(x):
                if c in own:
                    hit.add(c)
                elif c in foreign or state.get(c) is False or len(seen) > 60:
                    return None
                elif c not in seen:
                    seen.add(c)
                    queue.append(c)
        return hit
    todo, tried = {c for a in own for c in b.callees[a] | b.takes[a]}, set()
    for heads in (h for h, s in b.tables.items() if b.data_users[h] & own):
        todo |= b.tables[heads]
    while todo:
        a = todo.pop()
        if a in tried or a in own or a in foreign:
            continue
        tried.add(a)
        hit = only(a)
        if hit:
            why[a]['reached-only'] = 'from ' + ' '.join(hex(x) for x in sorted(hit)[:4]) + (' and %d more' % (len(hit) - 4) if len(hit) > 4 else '')
            todo |= b.callees[a] | b.takes[a]
        else:
            state[a] = False
    # Leads
    core = {a for a in why if {'location', 'anchor'} & set(why[a])}
    todo, via = list(core), {a: a for a in core}
    while todo:
        x = todo.pop()
        for c in b.callers[x]:
            if c in own:
                continue
            why[c].setdefault('caller', 'calls %#x' % via[x] + ('' if x == via[x] else ' through %#x' % x))
            if b.size[c] < b.size[via[x]] and c not in via:
                via[c] = via[x]
                todo.append(c)
    for x in core:
        for c in b.callees[x]:
            if c not in own and c not in foreign and len(b.callers[c]) <= 8:
                why[c].setdefault('callee', 'called by %#x' % x)
    strong = {a for a in why if any(RULES[k][0] != 'lead' for k in why[a])}
    group = collections.defaultdict(list)
    copies = collections.Counter(x.twin for x in b.rows)
    for a in sorted(strong):
        if b.size[a] >= 64 and copies[b.row[a].twin] <= 12:
            group[b.row[a].twin].append(a)
    for row in b.rows:
        if row.twin in group and row.start not in strong and row.start not in foreign:
            why[row.start]['twin'] = 'of ' + ' '.join(hex(x) for x in group[row.twin][:3])
    order = sorted(bisect.bisect_left(b.starts, a) for a in own)
    for i, j in zip(order, order[1:]):
        gap = b.starts[i + 1:j]
        if 0 < len(gap) <= 40 and not any(a in foreign for a in gap):
            for a in gap:
                why[a].setdefault('unit', 'between %#x and %#x' % (b.starts[i], b.starts[j]))
    r.why = {a: v for a, v in why.items() if v}
    r.tier = {a: min((RULES[k][0] for k in v), key=TIERS.index) for a, v in r.why.items()}
    r.foreign = foreign
    return r
