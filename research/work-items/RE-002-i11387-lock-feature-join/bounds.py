#!/usr/bin/env python3
"""RE-002 #11387: which cargo features must, and which cannot, be enabled in the crates of node #115? MIT, offline.

Cargo builds one copy of a crate per semver-compatible range and gives it the union of the features that its
dependents ask for. So, for a target crate P whose release is known, every dependency that P always has:

- adds the features P asks for to the dependency (lower bound);
- rules out each feature of P that would ask a dependency with a proven feature list for a feature outside
  that list, or would ask for a release outside the proven one (upper bound).

A row with several candidate releases only contributes what all of them agree on. bounds() repeats both rules
until nothing changes.
"""
import json
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
UNITS = ('RE-002-node115-cargo-metadata-oracle/node-units.tsv', 'RE-002-i11389-typeid-lockfile-graph/units.tsv',
         'RE-002-i11387-typeid-version-rows/units.tsv', 'RE-002-i11389-typeid-http-stack/units.tsv',
         'RE-002-i11387-typeid-version-rows/units-w2.tsv')

# cfg() facts of the build host and target of #115 (x86_64-unknown-linux-gnu). A name that is missing is unknown.
CFG_TRUE = {'unix', 'target_os="linux"', 'target_arch="x86_64"', 'target_env="gnu"', 'target_family="unix"',
            'target_pointer_width="64"', 'target_endian="little"', 'panic="unwind"', 'target_vendor="unknown"',
            'target_has_atomic="ptr"', 'target_has_atomic="64"', 'target_has_atomic="8"'}
CFG_KEYS = {c.split('=')[0] for c in CFG_TRUE if '=' in c}
CFG_FALSE = {'windows'}


def parse(v):
    core, _, pre = v.split('+')[0].partition('-')
    return tuple(int(x) for x in (core.split('.') + ['0', '0'])[:3]), pre


def compat(v):
    """The range in which cargo keeps only one release of a crate."""
    (a, b, c), _ = parse(v)
    return (a,) if a else (0, b) if b else (0, 0, c)


def intervals(req):
    """[low, high) of a requirement, both as (major, minor, patch); high None = unbounded."""
    low, high = (0, 0, 0), None

    def cap(h):
        return h if high is None else min(high, h)
    for part in req.split(','):
        m = re.fullmatch(r'\s*(\^|~|=|>=|<=|>|<)?\s*([0-9*x.]+)(-[0-9A-Za-z.-]+)?(\+\S+)?\s*', part)
        if not m:
            raise ValueError(req)
        op, nums = m[1] or '^', [x for x in m[2].split('.') if x not in ('*', 'x', '')]
        n = [int(x) for x in nums]
        if '*' in m[2] and n:
            op = '~' if len(n) == 2 else '^' if n[0] else '~'
        full = tuple((n + [0, 0, 0])[:3])
        up = (full[0] + 1, 0, 0) if len(n) < 2 else (full[0], full[1] + 1, 0)
        if op == '<':
            high = cap(full)
            continue
        if op == '<=':
            high = cap((full[0], full[1], full[2] + 1) if len(n) == 3 else up)
            continue
        low = max(low, (full[0], full[1], full[2] + 1) if op == '>' and len(n) == 3 else up if op == '>' else full)
        if op in ('>=', '>') or not n:
            continue
        if op == '~':
            high = cap(up)
        elif op == '=':
            high = cap((full[0], full[1], full[2] + 1) if len(n) == 3 else up)
        else:
            high = cap((full[0] + 1, 0, 0) if full[0] or len(n) == 1 else (0, full[1] + 1, 0)
                       if full[1] or len(n) == 2 else (0, 0, full[2] + 1))
    return low, high


def satisfies(v, req):
    core, pre = parse(v)
    low, high = intervals(req)
    return not pre and core >= low and (high is None or core < high)


def single_range(req):
    """The compat range a requirement lies in, or None when it spans several."""
    low, high = intervals(req)
    c = compat('.'.join(map(str, low)))
    end = (c[0] + 1, 0, 0) if len(c) == 1 else (0, c[1] + 1, 0) if len(c) == 2 else (0, 0, c[2] + 1)
    return c if high is not None and high <= end else None


def cfg(expr):
    """True, False or None (unknown) for a [target.'...'] key on the target of #115."""
    if expr is None:
        return True
    e = expr.strip()
    if not e.startswith('cfg('):
        return e == 'x86_64-unknown-linux-gnu'
    tok = re.findall(r'"[^"]*"|[A-Za-z_][\w]*|[(),=]', e[4:-1])

    def term(i):
        name = tok[i]
        if name in ('all', 'any', 'not') and i + 1 < len(tok) and tok[i + 1] == '(':
            i, args = i + 2, []
            while tok[i] != ')':
                v, i = term(i)
                args.append(v)
                if tok[i] == ',':
                    i += 1
            i += 1
            if name == 'not':
                return (None if args[0] is None else not args[0]), i
            if name == 'all':
                return (False if False in args else None if None in args else True), i
            return (True if True in args else None if None in args else False), i
        if i + 1 < len(tok) and tok[i + 1] == '=':
            key = f'{name}={tok[i + 2]}'
            return (True if key in CFG_TRUE else False if name in CFG_KEYS else None), i + 3
        return (True if name in CFG_TRUE else False if name in CFG_FALSE else None), i + 1
    return term(0)[0]


def expand(man, wanted):
    """cargo's feature closure: enabled features, activated optional dependencies, extra features per dependency."""
    feats, table = set(), man['features']
    optional = {d[0] for d in man['deps'] if d[5]}
    built = {d[0] for d in man['deps'] if cfg(d[6]) is True}  # resolver 2 skips dependencies of other platforms
    explicit = {i[4:] for v in table.values() for i in v if i.startswith('dep:')}
    act, extra, weak = set(), {}, []
    todo = list(wanted)
    while todo:
        f = todo.pop()
        if f in feats:
            continue
        if f in table:
            feats.add(f)
            for item in table[f]:
                if item.startswith('dep:'):
                    act.add(item[4:])
                elif '?/' in item:
                    weak.append(item.split('?/'))
                elif '/' in item:
                    d, g = item.split('/')
                    extra.setdefault(d, set()).add(g)
                    if d in optional and d in built:
                        act.add(d)
                        if d not in explicit:
                            todo.append(d)
                else:
                    todo.append(item)
        elif f in optional and f not in explicit:
            feats.add(f)
            act.add(f)
        elif f != 'default':
            raise KeyError(f)
    for d, g in weak:
        if d in act or d not in optional:
            extra.setdefault(d, set()).add(g)
    return feats, act, extra


def requests(man, wanted):
    """{(package, requirement): features} that a build with `wanted` surely asks for, and its own features."""
    feats, act, extra = expand(man, wanted)
    out = {}
    for alias, package, req, dep_feats, default, optional, target in man['deps']:
        if cfg(target) is not True or optional and alias not in act:
            continue
        out.setdefault((package, req), set()).update(dep_feats, extra.get(alias, ()), {'default'} if default else ())
    return feats, out


def declared(man):
    explicit = {i[4:] for v in man['features'].values() for i in v if i.startswith('dep:')}
    return set(man['features']) | {d[0] for d in man['deps'] if d[5] and d[0] not in explicit}


def forms(man, name, versions):
    """[(version, manifest)]: a release without a cached manifest stands twice, with those of its two neighbours."""
    return [(v, m) for v in versions for m in man.get(f'{name}-{v}~', [man.get(f'{name}-{v}')])]


def load():
    doc = json.loads((HERE / 'manifests.json').read_text())
    man = {k: doc['manifests'][v] if isinstance(v, str) else v for k, v in doc['manifests'].items()}
    for k, near in doc['neighbours'].items():
        # The lowest release that a dependency asks for moves with every release, its compatible range hardly ever does.
        man[k + '~'] = [{**man[n], 'deps': [[*d[:2], '.'.join(map(str, single_range(d[2]))), *d[3:]]
                                            for d in man[n]['deps'] if single_range(d[2])]} for n in near]
    table = json.loads((ITEMS / 'RE-002-i11387-crate-version-table/table.json').read_text())
    proven = {}
    for p in UNITS:
        for line in (ITEMS / p).read_text().splitlines():
            f = line.split('\t')
            if not line.startswith('#') and len(f) > 5 and f[4] == 'rel' and '@' not in f[2]:
                proven[f[1], compat(f[2])] = (f[2], {x for x in f[3].split(',') if x})
    nodes = {}
    for r in table['rows']:
        k = r['crate'], compat(r['versions'][0])
        if len({compat(v) for v in r['versions']}) > 1:
            continue
        nodes[k] = {'name': r['directory'], 'versions': r['versions'], 'proven': None,
                    'seen': set(r['features']['evidenced']), 'witness_off': {}}
    gated = json.loads((ITEMS / 'RE-002-i11387-cfg-gate-features/witnesses.json').read_text())['witnesses']
    for w in json.loads((HERE / 'witnesses.json').read_text()) + [
            {**w, 'range': compat(w['read'][-1]), 'packet': 'RE-002-i11387-cfg-gate-features'} for w in gated]:
        if (w['crate'], tuple(w['range'])) not in nodes:
            continue  # the row spans several compatible ranges
        n = nodes[w['crate'], tuple(w['range'])]
        if w['state'] == 'on':
            n['seen'].add(w['feature'])
        else:
            n['witness_off'][w['feature']] = w['packet']
    for k, (v, f) in proven.items():
        nodes.setdefault(k, {'name': f'{k[0]} {v}', 'seen': set()}).update(versions=[v], proven=f)
    for n in nodes.values():
        n['present'] = True
    for name, c, versions in doc['intermediates']:
        if (name, tuple(c)) not in nodes:
            nodes[name, tuple(c)] = {'name': f'{name} {".".join(map(str, c))}.x', 'versions': versions, 'proven': None,
                                     'seen': set(), 'present': False}
    return man, table, nodes


def bounds(man, nodes, use_proven=True, hide=()):
    """Lower bound, excluded features and reasons per node. `hide` = proven nodes to treat as unproven (control)."""
    known = {k: n['proven'] for k, n in nodes.items() if use_proven and n['proven'] is not None and k not in hide}
    low = {k: set(known.get(k, ())) for k in nodes}
    out = {k: {} for k in nodes}
    why = {k: {} for k in nodes}
    problems, dropped = set(), {}
    both = {k: forms(man, k[0], n['versions']) for k, n in nodes.items()}
    versions = {k: [v for v, _ in f] for k, f in both.items()}
    present = {k for k, n in nodes.items() if n['present']}
    mans = {k: [m for _, m in f] for k, f in both.items()}

    def edge(package, req):
        c = single_range(req)
        return (package, c) if c is not None and (package, c) in nodes else None

    def keep(t, at, reason):
        if len(at) == len(versions[t]):
            return False
        versions[t], mans[t] = [versions[t][i] for i in at], [mans[t][i] for i in at]
        gone = [v for v in nodes[t]['versions'] if v not in versions[t]]
        if nodes[t]['present'] and gone:
            dropped[t] = gone, reason
        return True

    def close(k, feats):
        """Features enabled in every candidate release that has a manifest."""
        got = [expand(m, feats)[0] for m in mans[k] if m]
        return set.intersection(*got) if got and all(mans[k]) else set(feats)
    for k, n in nodes.items():
        if k not in known:
            for f in close(k, n['seen']):
                low[k].add(f)
                why[k][f] = 'read from the binary'
            for f, packet in n.get('witness_off', {}).items():
                out[k][f] = f'read from the binary ({packet})'
        else:  # a proven list must agree with what was read from the binary
            for f in sorted(close(k, n['seen']) - low[k]):
                problems.add(f'{n["name"]}: {f} is read from the binary, but is not in the proven list')
            for f in sorted(set(n.get('witness_off', {})) & low[k]):
                problems.add(f'{n["name"]}: {f} is read as off from the binary, but is in the proven list')
    changed = True
    while changed:
        changed = False
        for k, n in nodes.items():
            if k not in present or not all(mans[k]):
                continue
            per = []
            for m in mans[k]:
                have = {f for f in low[k] if f in declared(m)}
                per.append(requests(m, have)[1])
            merged, reqs = {}, {}
            for per_version in per:
                here = {}
                for (package, req), feats in per_version.items():
                    t = edge(package, req)
                    if t is None:
                        continue
                    here.setdefault(t, set()).update(feats)
                    reqs.setdefault(t, set()).add(req)
                for t, feats in here.items():
                    merged.setdefault(t, []).append(feats)
            for t, lists in merged.items():
                if len(lists) < len(per):
                    continue
                if t not in present:
                    present.add(t)
                    changed = True
                if len(reqs[t]) == 1:  # every candidate release of the parent has the same requirement
                    req, = reqs[t]
                    fit = [i for i, v in enumerate(versions[t]) if satisfies(v, req)]
                    if not fit:
                        problems.add(f'{n["name"]} needs {t[0]} {req}, candidates are {",".join(versions[t])}')
                    elif keep(t, fit, f'{n["name"]} needs {req}'):
                        changed = True
                feats = set.intersection(*lists)
                # cargo only picks a release that declares every feature it is asked for
                fit = [i for i, m in enumerate(mans[t]) if not m or feats - {'default'} <= declared(m)]
                if not fit:
                    problems.add(f'{n["name"]} asks {t[0]} for {",".join(sorted(feats))}, which no candidate declares')
                elif keep(t, fit, f'{n["name"]} asks for {",".join(sorted(feats))}'):
                    changed = True
                feats = {f for f in feats if all(not m or f in declared(m) for m in mans[t])}
                new = close(t, feats) - low[t]
                if t in known:
                    if not all(mans[t]):
                        new.discard('default')  # no manifest: the crate may not declare it
                    if new:
                        problems.add(f'{n["name"]} asks {nodes[t]["name"]} for {",".join(sorted(new))}, not in the proven list')
                elif new:
                    low[t] |= new
                    for f in new:
                        why[t].setdefault(f, n['name'])
                    changed = True
        for k, n in nodes.items():
            if k in known or k not in present or not all(mans[k]):
                continue
            for f in set.intersection(*[declared(m) for m in mans[k]]) - set(out[k]) - low[k]:
                reasons = []
                for m in mans[k]:
                    feats, reqs = requests(m, {f} | {g for g in low[k] if g in declared(m)})
                    bad = [f'enables {g}' for g in feats & set(out[k])]
                    for (package, req), asked in reqs.items():
                        t = edge(package, req)
                        if t is None:
                            continue
                        tm = [x for x in mans[t] if x]
                        if len(tm) != len(mans[t]):
                            continue
                        got = set.intersection(*[expand(x, {g for g in asked if g in declared(x)})[0] for x in tm])
                        if t in known and got - known[t]:
                            bad.append(f'asks {nodes[t]["name"]} for {",".join(sorted(got - known[t]))}')
                        elif t not in known and got & set(out[t]):
                            bad.append(f'asks {nodes[t]["name"]} for {",".join(sorted(got & set(out[t])))}')
                    if not bad:
                        break
                    reasons.append(sorted(bad)[0])
                else:
                    out[k][f] = reasons[0]
                    changed = True
    for k, n in nodes.items():
        if low[k] & set(out[k]):
            problems.add(f'{n["name"]}: both required and excluded: {",".join(sorted(low[k] & set(out[k])))}')
    versions = {k: list(dict.fromkeys(v)) for k, v in versions.items()}
    return low, out, why, sorted(problems), present, versions, dropped


def rows(man, nodes, **kw):
    low, out, why, problems, present, versions, dropped = bounds(man, nodes, **kw)
    res = []
    for k, n in sorted(nodes.items()):
        if k not in present:
            continue
        ms = [m for _, m in forms(man, k[0], versions[k])]
        every = set().union(*[declared(m) for m in ms if m])
        openf = every - low[k] - set(out[k])
        state = ('typeid' if n['proven'] is not None else 'no_manifest' if not all(ms) else
                 'closed' if not openf else 'bounded')
        res.append({'node': n['name'], 'crate': k[0], 'versions': versions[k], 'state': state,
                    'intermediate': not n['present'], 'from_neighbours': any(f'{k[0]}-{v}~' in man for v in versions[k]), 'on': sorted(low[k]),
                    'on_because': {f: why[k][f] for f in sorted(why[k])},
                    'off': {f: out[k][f] for f in sorted(out[k])}, 'open': sorted(openf)})
    return res, problems, {nodes[k]['name']: v for k, v in dropped.items()}
