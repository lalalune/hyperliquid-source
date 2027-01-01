#!/usr/bin/env python3
"""Give every .text function of node #115 an owner, or say why it has none.

  python3 owners.py            rebuild the tables from the binary and the registry
  python3 owners.py --check    rebuild and compare with the committed tables
  python3 owners.py --patch    rebuild, keep owners.tsv.gz (Git LFS) and write the rows that changed to owners-patch.tsv

Rules run in a fixed order and the first answer is kept. `proved` rests on evidence in the function itself or on a
matched body whose symbol names the owner. `lead` is a guess with a measured error rate. See README.md.
"""
import argparse, bisect, collections, csv, gzip, io, itertools, json, os, re, subprocess, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET))
import decode, labels  # noqa: E402
from features import Features, LOW, ROOT, path_owner  # noqa: E402

FOLDS = 10
PROVED = ('own-type', 'registered-symbol', 'registered-component', 'own-location', 'crate-location', 'drop-slot', 'copy')
LEADS = ('type-unsettled', 'registered-claim', 'masked-twin', 'symbol-order', 'inlined-location', 'inventory', 'library-location',
         'vtable-sibling', 'callers-first-party', 'callers-dependency')
SERDE = {'crate:serde_core', 'crate:serde_json', 'crate:rmp_serde', 'crate:serde', 'crate:rmp'}
FOLD = {'crate:bincode': 'component:serialization'}
SHARED = re.compile(r'(?i)L1Map|l1map|l1_map|from_unique_rows|SmallMap|small map|64-entry pair map|lock scope|lock_id|LimitedDisplay|rolling record writer|lazy append writer|line writer')
PLACEHOLDER = re.compile(r'(?:MessagePack|JSON) (?:struct|action) reader')
WORD = re.compile(r'\b[A-Z][A-Za-z0-9]+')
SUBJECT = re.compile(r'(?:[Ss]erialize for|expecting ?\((?:\w+ )*|(?:struct|enum) serialize|derived) ?([A-Z]\w+)')
PATH = re.compile(r'(?:base|db|evm_rpc|global_constants|info_server|l1|net_utils|node)/src/[\w/]+\.rs')
BASENAME = re.compile(r'\b([a-z]\w*\.rs):\d+')


def path_component(path, components):
    return path_owner(path.replace('::', '/') + '.rs', components)


class Registry:
    """The byte-window registry and the component inventories at one commit, so that later windows do not change the result."""

    def __init__(self, commit):
        self.commit = commit
        show = lambda p: subprocess.run(['git', 'show', f'{commit}:{p}'], cwd=ROOT, check=True, capture_output=True).stdout
        index = json.loads(show('research/byte-windows.json'))
        self.windows = list(index['windows'])
        for shard in index['shards']:
            self.windows += json.loads(show(shard))['windows']
        self.windows = [w for w in self.windows if w['target'] == 'node115']
        names = subprocess.run(['git', 'ls-tree', '-d', '--name-only', commit, 'research/work-items/'], cwd=ROOT, check=True,
                               capture_output=True, text=True).stdout.split()
        self.inventories = {}
        for name in names:
            m = re.search(r'-node115-(.+)-mapped-inventory$', name)
            if m:
                rows = list(csv.DictReader(io.StringIO(show(name + '/inventory.tsv').decode()), delimiter='\t', strict=True))
                rows = [r for r in rows if not r.get('scope') or r['scope'] == m[1]]
                self.inventories[m[1]] = {int(r.get('start_va') or r['start'], 16): was_registered(r) for r in rows}


def was_registered(row):
    """Whether an inventory row was already a registered window when the inventory was written."""
    flags = [row.get(k) for k in ('in_registry', 'in_registered', 'in_registered_bridge', 'registered_id', 'registered_window_id', 'registered_component', 'window_id')]
    return any(v not in (None, '', '0') for v in flags) or 'registered' in re.split(r'[,;_]', row.get('sources') or '')


def location_crate(path):
    m = re.match(r'(?:/home/ubuntu/hl/code_Mainnet/)?z_(?:vendor|forks)/([^/]+)/', path)
    if m:
        crate = 'crate:' + re.sub(r'-\d.*', '', re.sub(r'-fork$', '', m[1])).replace('-', '_')
        return FOLD.get(crate, crate)
    m = re.match(r'/rustc/[0-9a-f]+/library/(\w+)', path) or re.match(r'/rust/deps/([\w-]+?)-\d', path)
    return 'sysroot:' + m[1].replace('-', '_') if m else None


class Rules:
    """Every rule maps a function start to (owner, evidence) or None. `hidden` starts have no registry entry."""

    def __init__(self, features, registry, types):
        self.x, self.registry, self.types = features, registry, types
        self.window, self.touched = {}, []
        for w in registry.windows:
            f = features.by.get(w['start'])
            if f and f[1] == w['end']:
                self.window[w['start']] = w
        for a, w in list(self.window.items()):
            seen = set()
            m = re.match(r'masked twin of FDE (0x[0-9a-f]+)', w['label'])
            while m and int(m[1], 16) in self.window and m[1] not in seen:
                seen.add(m[1])
                w = self.window[int(m[1], 16)]
                m = re.match(r'masked twin of FDE (0x[0-9a-f]+)', w['label'])
            if seen and w.get('dependency') == self.window[a].get('dependency'):
                self.window[a] = dict(self.window[a], label=w['label'] + ' [unverified twin]')
        spans = sorted((w['start'], w['end']) for w in registry.windows)
        self.spans, self.reach = [a for a, _ in spans], list(itertools.accumulate((b for _, b in spans), max))
        names = collections.defaultdict(set)
        for p, c in features.component.items():
            names[p.rsplit('/', 1)[1]].add(c)
        self.basename = {n: next(iter(c)) for n, c in names.items() if len(c) == 1 and n not in ('mod.rs', 'utils.rs', 'types.rs')}
        self.label_crate = {}
        for a, w in self.window.items():
            if w.get('dependency'):
                owner, basis = labels.dependency_owner(w)
                self.label_crate[a] = (FOLD.get(owner, owner), basis)
        self.claims = collections.defaultdict(list)
        for name, starts in registry.inventories.items():
            for a in starts:
                self.claims[a].append(name)
        self.hide(())

    def overlapped(self, a, b):
        i = bisect.bisect_left(self.spans, b) - 1
        return i >= 0 and self.reach[i] > a

    def hide(self, hidden):
        self.hidden = set(hidden)
        self.reliable = self._reliable_files()
        self.named = self._named_neighbours()

    def label_subject(self, label):
        """The component of the source path, or else of the one type, that the label says the function is about."""
        paths = {self.x.component[p] for p in PATH.findall(label) if p in self.x.component}
        if len(paths) == 1:
            return 'component:' + paths.pop(), 'the label cites a source file'
        m = SUBJECT.search(label)
        row = self.types.get(m[1]) if m else None
        if row and row['basis'] in ('file', 'path', 'reviewed', 'payload'):
            return row['owner'], f"the label is about {m[1]} ({row['basis']})"
        return None

    def label_components(self, label):
        """Components that a label names through a source path, a file name or a known type."""
        subject = self.label_subject(label)
        if subject:
            return {subject[0]}
        label = re.sub(r'\[[^\]]*\]', '', label)
        out = {'component:' + self.x.component[p] for p in PATH.findall(label) if p in self.x.component}
        out |= {'component:' + self.basename[n] for n in BASENAME.findall(label) if n in self.basename}
        if SHARED.search(label):
            return out | {'component:foundation'}
        for word in WORD.findall(label):
            t = self.types.get(word)
            if t and t['owner'] and t['basis'] in ('file', 'path', 'reviewed', 'payload'):
                out.add(t['owner'])
        return out

    # Proved ---------------------------------------------------------------------------------------------------------
    def own_type(self, a):
        for t in sorted(self.x.types[a]):
            row = self.types[t]
            if row['owner'] and row['basis'] in ('file', 'path', 'reviewed', 'payload', 'dependency'):
                return row['owner'], f"{t} ({row['basis']})"

    def type_table(self, a):
        """The function uses a static field or variant name table that, among functions naming a type, only one type uses."""
        owned = {t for p in self.x.name_tables[a] for t in [self.x.table_type.get(p)] if t}
        if len(owned) == 1 and not self.x.types[a]:
            t = owned.pop()
            row = self.types[t]
            if row['owner'] and row['basis'] in ('file', 'path', 'reviewed', 'payload', 'dependency'):
                return row['owner'], f"name table of {t} ({row['basis']})"

    def registered_symbol(self, a):
        if a in self.hidden or a not in self.label_crate:
            return None
        owner, basis = self.label_crate[a]
        if owner and not (basis != 'symbol' and 'unverified' in self.window[a]['label']):
            return owner, basis
        return None

    def registered_component(self, a):
        w = self.window.get(a)
        if a in self.hidden or not w or w.get('dependency'):
            return None
        mine = 'component:' + w['component']
        return (mine, 'label') if self.label_components(w['label']) == {mine} else None

    def own_location(self, a):
        x = self.x
        own = {p for p in x.locations[a] if p[0] in x.component and p not in x.travels and not LOW.match(p[0])}
        comps = {x.component[p[0]] for p in own}
        if len(comps) == 1:
            p = min(own)
            return 'component:' + comps.pop(), f'{p[0]}:{p[1]}'
        return None

    def _library(self, a):
        x = self.x
        files = {p[0] for p in x.locations[a]}
        if not files or x.types[a] or any(p in x.component for p in files):
            return None
        return {location_crate(p) for p in files} - {None}

    def _reliable_files(self):
        """Library source files that, alone in a function, named its registered owner in 95% of five or more cases.

        Files of serde crates never count: a function that holds only those can be derived code of a type it does not name.
        """
        right, total = collections.Counter(), collections.Counter()
        for a in self.window:
            if a in self.hidden:
                continue
            crates = self._library(a)
            if not crates or len(crates) != 1:
                continue
            truth = self.truth(a)
            if truth and not crates <= SERDE:
                for p in {p[0] for p in self.x.locations[a]}:
                    total[p] += 1
                    right[p] += truth in crates
        return {p for p, n in total.items() if n >= 5 and right[p] >= .95 * n}

    def crate_location(self, a):
        crates = self._library(a)
        if not crates or len(crates) != 1:
            return None
        files = {p[0] for p in self.x.locations[a]}
        if not files <= self.reliable:
            return None
        return next(iter(crates)), 'only ' + ', '.join(sorted(f.rsplit('/src/', 1)[-1] for f in files))[:80]

    def drop_slot(self, a):
        return ('sysroot:core', 'first slot of a vtable') if a in self.x.drop_slots else None

    # Leads ----------------------------------------------------------------------------------------------------------
    def type_unsettled(self, a):
        for t in sorted(self.x.types[a]):
            row = self.types[t]
            if row['owner']:
                return row['owner'], f"{t} ({row['basis']})"

    def registered_claim(self, a):
        w = self.window.get(a)
        if a in self.hidden or not w:
            return None
        if w.get('dependency'):
            owner = self.label_crate[a][0]
            return (owner, 'twin of a labelled function') if owner else None
        if w['component'] == 'foundation' and PLACEHOLDER.search(w['label']):
            return None
        return 'component:' + w['component'], 'component of the window; its label names no type or path that agrees'

    def inlined_location(self, a):
        x = self.x
        first = [p for p in x.locations[a] if p[0] in x.component]
        for group in ([p for p in first if not LOW.match(p[0])], first):
            count = collections.Counter(x.component[p[0]] for p in group).most_common(2)
            if count:
                tied = len(count) > 1 and count[0][1] == count[1][1]
                return None if tied else ('component:' + count[0][0], 'most Locations; they can be inlined')
        return None

    def inventory(self, a):
        c = [n for n in self.claims.get(a, ()) if not (a in self.hidden and self.registry.inventories[n][a])]
        return ('component:' + c[0], 'only this inventory lists it') if len(c) == 1 else None

    def derived_part(self, a):
        """Only serde Locations, and every direct caller names a type of one owner: likely an outlined part of that type's decoder."""
        crates, callers = self._library(a), self.x.callers.get(a)
        if not callers or not crates or not crates <= SERDE:
            return None
        owners = {(self.own_type(c) or self.type_unsettled(c) or (None,))[0] for c in callers}
        if len(owners) == 1 and None not in owners:
            named = sorted({t for c in callers for t in self.x.types[c]})
            return owners.pop(), 'called only by decoders of ' + ', '.join(named[:3])
        return None

    def library_location(self, a):
        crates = self._library(a)
        if not crates:
            return None
        outer = {c for c in crates if not c.startswith('sysroot:')} or crates
        if len(outer) > 1 and outer <= SERDE | {'crate:hashbrown', 'crate:indexmap', 'crate:ruint', 'crate:primitive_types'}:
            outer = outer & SERDE or outer
        return (sorted(outer)[0], 'Locations of ' + ', '.join(sorted(crates))) if len(outer) == 1 or outer <= SERDE else None

    def _named_neighbours(self):
        """Functions with a mangled name whose body occurs once, in address order."""
        out = []
        for i, f in enumerate(self.x.functions):
            w = self.window.get(f[0])
            if w and f[0] not in self.hidden and len(self.x.masked[f[3]]) == 1:
                m = re.search(r'_(ZN[\w$.]+E)\b', w['label'])
                if m:
                    out.append((i, re.sub(r'17h[0-9a-f]{16}E$', '', m[1])))
        return [i for i, _ in out], [n for _, n in out]

    def symbol_order(self, a):
        at, names = self.named
        i = self.x.index[a]
        r = bisect.bisect_left(at, i)
        s = r + 1 if r < len(at) and at[r] == i else r
        if not 0 < r or s >= len(at) or at[s] - at[r - 1] > 12 or names[r - 1] > names[s]:
            return None
        prefix = os.path.commonprefix([names[r - 1], names[s]])
        if len(prefix) < 20:
            return None
        crate = labels.crate_of('::'.join(labels.legacy_path(prefix + 'E'))) if not prefix.startswith('ZN4core3ptr') else 'core'
        owner = labels.owner_of(crate) if crate else None
        return (FOLD.get(owner, owner), 'between ' + prefix[:60]) if owner else None

    # Combination ----------------------------------------------------------------------------------------------------
    def truth(self, a):
        """The reviewed owner of a registered function, or None when the label does not really name one."""
        w = self.window.get(a)
        if not w:
            return None
        if w.get('dependency'):
            owner, basis = self.label_crate[a]
            return owner if basis == 'symbol' else None
        mine = 'component:' + w['component']
        return mine if w['component'] != 'foundation' or self.label_components(w['label']) == {mine} else None

    def assign(self):
        """Owner of every function: start -> (class, owner, rule, evidence)."""
        x, out = self.x, {}
        single = [('own-type', self.own_type), ('registered-symbol', self.registered_symbol), ('registered-component', self.registered_component),
                  ('own-location', self.own_location), ('crate-location', self.crate_location), ('drop-slot', self.drop_slot)]
        for a in x.by:
            for name, rule in single:
                r = rule(a)
                if r:
                    out[a] = ('proved', r[0], name, r[1])
                    break
        self.copies = self._spread(x.members, {a: r[1] for a, r in out.items()}, 16)
        for a, (owner, other) in self.copies.items():
            out[a] = ('proved', owner, 'copy', f'same code and destinations as {other:#x}')
        twins = self._spread(x.masked, {a: r[1] for a, r in out.items()}, 32)
        simple = [('type-unsettled', self.type_unsettled), ('registered-claim', self.registered_claim),
                  ('masked-twin', lambda a: (twins[a][0], f'same masked body as {twins[a][1]:#x}') if a in twins else None),
                  ('symbol-order', self.symbol_order), ('inlined-location', self.inlined_location), ('inventory', self.inventory),
                  ('library-location', self.library_location)]
        for a in x.by:
            if a in out:
                continue
            for name, rule in simple:
                r = rule(a)
                if r:
                    out[a] = ('lead', r[0], name, r[1])
                    break
        slots = self.siblings(out)
        for a in x.by:
            if a not in out and a in slots:
                out[a] = ('lead', slots[a], 'vtable-sibling', 'other methods of its vtables')
        for _ in range(4):
            new = {}
            for a in x.by:
                if a not in out and x.callers.get(a):
                    owners = {out[c][1] if c in out else None for c in x.callers[a]}
                    if len(owners) == 1 and None not in owners:
                        owner = owners.pop()
                        new[a] = ('lead', owner, 'callers-' + side(owner), f'all {len(x.callers[a])} callers')
            if not new:
                break
            out.update(new)
        for a in x.by:
            if a not in out:
                out[a] = ('unknown', '', 'none', self.reason(a, out))
        return out

    def _spread(self, groups, known, smallest):
        """Carry an owner to the other members of a group when all labelled members agree."""
        out = {}
        for members in groups.values():
            if len(members) < 2 or self.x.size[members[0]] < smallest:
                continue
            owners = {known[a] for a in members if a in known}
            if len(owners) == 1:
                first = next(a for a in members if a in known)
                out.update({a: (known[first], first) for a in members if a not in known})
        return out

    def siblings(self, out):
        votes = collections.defaultdict(set)
        for _, _, _, _, methods in self.x.vtables:
            for a in methods:
                votes[a] |= {out[m][1] for m in methods if m != a and m in out and out[m][0] == 'proved' and out[m][1]}
        return {a: next(iter(v)) for a, v in votes.items() if len(v) == 1}

    def reason(self, a, out):
        x = self.x
        if x.types[a]:
            return 'names type ' + min(x.types[a]) + ', whose component is not settled'
        if any(p[0] in x.component for p in x.locations[a]):
            return 'first-party: equally many Locations of several components'
        if len(self.claims.get(a, ())) > 1:
            return 'listed by several inventories: ' + ', '.join(self.claims[a])
        c = x.callers.get(a)
        if x.locations[a]:
            return 'only Locations of several libraries'
        if not c:
            return 'no evidence of its own; only reached through a table' if a in x.method_slots else 'no evidence of its own and no direct caller found'
        return 'no evidence of its own; its callers have no owner' if not any(k in out for k in c) else 'no evidence of its own; its callers have different owners'


def side(owner):
    return 'first-party' if owner.startswith('component:') else 'dependency'


def family(owner):
    return 'serde' if owner in SERDE else owner


def hold_out(rules):
    """Hide a tenth of the registry at a time and compare each rule's answer with the hidden reviewed owner."""
    score = collections.defaultdict(collections.Counter)
    miss = collections.defaultdict(collections.Counter)
    x = rules.x
    truth = {a: t for a in rules.window for t in [rules.truth(a)] if t}
    for fold in range(FOLDS):
        test = [a for i, a in enumerate(sorted(truth)) if i % FOLDS == fold]
        rules.hide(test)
        out = rules.assign()
        for a in test:
            for name, rule in (('own-type', rules.own_type), ('type-table (not used)', rules.type_table), ('type-unsettled', rules.type_unsettled), ('own-location', rules.own_location),
                               ('crate-location', rules.crate_location), ('drop-slot', rules.drop_slot), ('inlined-location', rules.inlined_location),
                               ('inventory', rules.inventory), ('derived-part (not used)', rules.derived_part), ('library-location', rules.library_location), ('symbol-order', rules.symbol_order),
                               ('first answer', lambda a: out[a][1:] if out[a][1] else None)):
                if name in ('own-type', 'type-unsettled') and (x.size[a] <= 64 or name == 'type-unsettled' and rules.own_type(a)):
                    continue
                if name == 'inlined-location' and rules.own_location(a) or name == 'library-location' and rules.crate_location(a):
                    continue
                r = rule(a)
                if r:
                    tally(score, miss, name, a, r[0], truth[a])
            for name in ('copy', 'masked-twin', 'vtable-sibling', 'callers-first-party', 'callers-dependency'):
                if out[a][2] == name:
                    tally(score, miss, name, a, out[a][1], truth[a])
            tally(score, miss, 'final ' + out[a][0], a, out[a][1] or 'none:', truth[a])
    rules.hide(())
    return score, miss


def tally(score, miss, name, a, answer, truth):
    s = score[name]
    s['tested'] += 1
    if side(truth) == 'first-party':
        s['first_party'] += 1
        s['first_party_same_owner'] += answer == truth
    s['same_owner'] += family(answer) == family(truth)
    s['same_side'] += side(answer) == side(truth)
    if family(answer) != family(truth):
        miss[name][f'{answer} | {truth}'] += 1


def tsv(header, rows):
    return '\t'.join(header) + '\n' + ''.join('\t'.join(map(str, r)) + '\n' for r in rows)


def ruled(rows, before):
    """Rows (type, owner, basis, ...) with the corrections of type-rulings.tsv applied, or with them taken back (`before`)."""
    with open(PACKET / 'type-rulings.tsv') as fh:
        rulings = {r['type']: r for r in csv.DictReader(fh, delimiter='\t', strict=True)}
    out = []
    for r in rows:
        new = rulings.get(r[0])
        if new:
            old, late = (new['old_owner'], new['old_basis']), (new['owner'], new['basis'])
            if tuple(r[1:3]) != (late if before else old):
                raise SystemExit(f'type-rulings.tsv does not fit the row of {r[0]}')
            r = (r[0],) + (old if before else late) + tuple(r[3:])
        out.append(r)
    return out


def build(commit):
    """The tables of this packet were built before type-rulings.tsv, so the rulings are taken back here."""
    registry = Registry(commit)
    with open(PACKET / 'type-owners.tsv') as fh:
        head, *rows = csv.reader(fh, delimiter='\t', strict=True)
    types = {r[0]: dict(zip(head, r)) for r in ruled(rows, before=True)}
    features = Features(decode.Image(), decode.load())
    rules = Rules(features, registry, types)
    score, miss = hold_out(rules)
    out = rules.assign()
    return rules, out, score, miss


def tables(rules, out, score, miss):
    x, files = rules.x, {}
    components = [c['id'] for c in x.components]
    registered = {a: w.get('dependency') or w['component'] for a, w in rules.window.items()}
    compared = {a: 1 if a in rules.window else 2 if rules.overlapped(a, f[1]) else 0 for a, f in x.by.items()}
    rows = [(f'{a:#x}', f'{f[1]:#x}', x.size[a], compared[a], out[a][0], out[a][1], out[a][2], out[a][3], registered.get(a, ''), ' '.join(rules.claims.get(a, ())))
            for a, f in x.by.items()]
    files['owners.tsv'] = tsv(('start_va', 'end_va', 'size', 'compared', 'class', 'owner', 'rule', 'evidence', 'registered_as', 'inventories'), rows)

    # Double claims: the decided owner must be a claimant, otherwise the claim stays open.
    double = []
    for a, names in sorted(rules.claims.items()):
        if len(names) < 2 or a not in x.by:
            continue
        cls, owner, rule, evidence = out[a]
        short = owner.split(':', 1)[-1]
        inside = short in names and owner.startswith('component:')
        state = ('settled' if inside else 'settled, none of the claimants') if cls == 'proved' else 'lead' if inside else 'open'
        double.append((f'{a:#x}', f'{x.by[a][1]:#x}', x.size[a], ' '.join(names), state, owner, rule, evidence))
    files['double-claims.tsv'] = tsv(('start_va', 'end_va', 'size', 'inventories', 'state', 'owner', 'rule', 'evidence'), double)

    # Windows whose registered owner is contradicted.
    moves = []
    for a, w in sorted(rules.window.items()):
        tag, mine = w.get('dependency'), 'component:' + w['component']
        for name, rule in (('own-type', rules.own_type), ('own-location', rules.own_location), ('type-unsettled', rules.type_unsettled),
                           ('drop-slot', rules.drop_slot), ('label', lambda a: rules.label_subject(w['label']))):
            r = rule(a)
            if not r:
                continue
            if tag and r[0].startswith('component:') and name != 'label':
                kind = 'dependency tag on derived code of a first-party type'
            elif tag or r[0] == mine:
                break
            elif name == 'type-unsettled':
                kind = 'unsettled type'
            elif name == 'drop-slot':
                kind = 'drop glue counted as a component'
            elif mine == 'component:foundation' and PLACEHOLDER.search(w['label']):
                kind = 'window has no real owner yet'
            elif name == 'label':
                kind = 'label and component disagree'
            else:
                kind = ('other component, action payload' if '(payload)' in r[1] else
                        'other component, source file' if name == 'own-location' or '(reviewed)' not in r[1] else 'other component, type table')
            moves.append((f'{a:#x}', x.size[a], w['id'], w['component'], tag or '', r[0], kind, r[1], w['label'][:100].replace('\t', ' ')))
            break
    files['proposed-moves.tsv'] = tsv(('start_va', 'size', 'window_id', 'component', 'dependency', 'proposed_owner', 'kind', 'evidence', 'label'), moves)

    # Per component and per dependency.
    table = []
    group = collections.defaultdict(list)
    for a in x.by:
        group[out[a][1] or 'unknown'].append(a)
    order = ['component:' + c for c in components] + sorted((o for o in group if not o.startswith('component:')), key=lambda o: (o == 'unknown', -sum(x.size[a] for a in group[o]), o))
    for o in order:
        p = [a for a in group[o] if out[a][0] == 'proved']
        q = [a for a in group[o] if out[a][0] != 'proved']
        s = lambda v: sum(x.size[a] for a in v)
        done = [a for a in p if compared[a] == 1]
        table.append((o, len(p), s(p), len(done), s(done), f'{100 * s(done) / s(p):.1f}' if p else '', len(q), s(q), len([a for a in q if compared[a] == 1]), s([a for a in q if compared[a] == 1])))
    files['per-owner.tsv'] = tsv(('owner', 'proved_functions', 'proved_bytes', 'proved_compared_functions', 'proved_compared_bytes', 'proved_compared_percent_of_bytes',
                                  'other_functions', 'other_bytes', 'other_compared_functions', 'other_compared_bytes'), table)

    files['dex-registry-inventory.tsv'] = tsv(('start_va', 'end_va', 'size', 'class', 'rule', 'evidence', 'registered_id', 'also_listed_by'), [
        (f'{a:#x}', f'{x.by[a][1]:#x}', x.size[a], out[a][0], out[a][2], out[a][3], rules.window[a]['id'] if a in rules.window else '', ' '.join(rules.claims.get(a, ())))
        for a in x.by if out[a][1] == 'component:dex-registry'])

    by_rule = collections.defaultdict(lambda: [0, 0, 0, 0])
    for a in x.by:
        r = by_rule[out[a][0] + ' ' + out[a][2]]
        r[0] += 1
        r[1] += x.size[a]
        if compared[a] == 0:
            r[2] += 1
            r[3] += x.size[a]
    classes = collections.defaultdict(lambda: [0, 0, 0, 0])
    for k, v in by_rule.items():
        for i in range(4):
            classes[k.split()[0]][i] += v[i]
    reasons = collections.defaultdict(lambda: [0, 0])
    for a in x.by:
        if out[a][0] == 'unknown':
            k = re.sub(r'(names type) \w+,', r'\1 T,', re.sub(r': .*', '', out[a][3]))
            reasons[k][0] += 1
            reasons[k][1] += x.size[a]
    summary = {
        'target_sha256': decode.SHA, 'registry_commit': rules.registry.commit, 'functions': len(x.by), 'bytes': sum(x.size.values()),
        'columns': ['functions', 'bytes', 'uncompared_functions', 'uncompared_bytes'],
        'classes': dict(sorted(classes.items())),
        'rules': {f'{c} {r}': by_rule[f'{c} {r}'] for c, rs in (('proved', PROVED), ('lead', LEADS), ('unknown', ('none',))) for r in rs if f'{c} {r}' in by_rule},
        'unknown_reasons': dict(sorted(reasons.items(), key=lambda kv: -kv[1][1])),
        'hold_out': {k: dict(score[k], most_common_misses=miss[k].most_common(6)) for k in sorted(score)},
        'reliable_library_files': sorted(rules.reliable),
        'double_claims': dict(sorted(collections.Counter(r[4] for r in double).items())),
        'moves': dict(sorted(collections.Counter(r[6] for r in moves).items())),
        'type_basis': dict(sorted(collections.Counter(t['basis'] for t in rules.types.values()).items())),
    }
    files['summary.json'] = json.dumps(summary, indent=1) + '\n'
    return files, summary


def stored(name, patched=True):
    """A committed table. owners.tsv is owners.tsv.gz with the rows of owners-patch.tsv, if there is one, in place of the old ones."""
    p = PACKET / name
    if p.exists():
        return p.read_text()
    text, patch = gzip.decompress((PACKET / (name + '.gz')).read_bytes()).decode(), PACKET / name.replace('.tsv', '-patch.tsv')
    if not patched or not patch.exists():
        return text
    new = {line.split('\t', 1)[0]: line for line in patch.read_text().splitlines(True)[1:]}
    out = [new.pop(line.split('\t', 1)[0], line) for line in text.splitlines(True)]
    if new:
        raise SystemExit(f'{patch.name}: {len(new)} rows are not in {name}.gz')
    return ''.join(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--check', action='store_true')
    ap.add_argument('--patch', action='store_true')
    ap.add_argument('--commit', help='registry commit; default is the one in summary.json')
    args = ap.parse_args()
    commit = args.commit or json.loads((PACKET / 'summary.json').read_text())['registry_commit']
    files, summary = tables(*build(commit))
    for name, text in files.items():
        if args.check:
            if stored(name) != text:
                raise SystemExit(f'{name}: the rebuilt table differs')
        elif len(text) > 1 << 20 and args.patch:
            old, new = stored(name, False).splitlines(True), text.splitlines(True)
            if [r.split('\t', 1)[0] for r in old] != [r.split('\t', 1)[0] for r in new]:
                raise SystemExit(f'{name}: the stored table has other functions')
            (PACKET / name.replace('.tsv', '-patch.tsv')).write_text(new[0] + ''.join(b for a, b in zip(old[1:], new[1:]) if a != b))
        elif len(text) > 1 << 20:
            (PACKET / (name + '.gz')).write_bytes(gzip.compress(text.encode(), 9, mtime=0))
        else:
            (PACKET / name).write_text(text)
    print(json.dumps(summary, indent=1))


if __name__ == '__main__':
    main()
