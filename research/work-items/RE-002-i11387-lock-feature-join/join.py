#!/usr/bin/env python3
"""RE-002 #11387: join src/hl-node/Cargo.lock with the crate versions and features of node #115. MIT, offline.

  join.py --record   write hl-node-graph.tsv from `cargo tree` and `cargo metadata` (cargo 1.95.0)
  join.py            write join.json from hl-node-graph.tsv, manifests.json and the version table
  join.py --check    compare join.json, and hl-node-graph.tsv with the current Cargo.lock
"""
import collections
import hashlib
import json
from pathlib import Path
import subprocess
import sys

import bounds

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
LOCK = ROOT / 'src/hl-node/Cargo.lock'
LINUX = ['--target', 'x86_64-unknown-linux-gnu']


def cargo(*args):
    return subprocess.run(['cargo', '+1.95.0', *args, '--offline', '--locked'], cwd=LOCK.parent, check=True,
                          capture_output=True, text=True).stdout


def record():
    pk = json.loads(cargo('metadata', '--format-version', '1'))['packages']
    # First-party packages live next to hl-node. Third-party ones come from a vendor directory or a registry.
    ext = {(p['name'], p['version']) for p in pk if p['source'] or '/vendor/' in p['manifest_path']}
    macro = {(p['name'], p['version']) for p in pk if any('proc-macro' in t['kind'] for t in p['targets'])}

    def tree(edges):
        got = {}
        for line in cargo('tree', *LINUX, '-e', edges, '--prefix', 'none', '-f', '{p}|{f}').splitlines():
            p, _, f = line.replace(' (*)', '').partition('|')
            name, vers = p.split()[:2]
            got.setdefault((name, vers[1:]), set()).add(f)
        return got
    linked, built = tree('normal,no-proc-macro'), tree('normal,build')
    rows = []
    for k in sorted(ext):
        role = 'linked' if k in linked and k not in macro else 'host' if k in built else 'not_built'
        feats = (linked if role == 'linked' else built).get(k, {''})
        rows.append([*k, role, ' / '.join(sorted(feats))])
    return [['# Cargo.lock sha256', hashlib.sha256(LOCK.read_bytes()).hexdigest(), 'packages', str(len(pk))]] + rows


def vendored(name, version):
    return sorted(str(p.relative_to(ROOT)) for p in ROOT.glob(f'src/**/vendor/{name}-{version}') if p.is_dir())


def join():
    man, table, nodes = bounds.load()
    res, problems, dropped = bounds.rows(man, nodes)
    by = {(r['crate'], bounds.compat(r['versions'][0])): r for r in res}
    lines = [l.split('\t') for l in (HERE / 'hl-node-graph.tsv').read_text().splitlines()]
    lock = {(r[0], bounds.compat(r[1])): r for r in lines[1:]}
    names = collections.defaultdict(set)
    for (name, c) in by:
        names[name].add(c)
    packages, host = [], host_units()
    for (name, c), (_, vers, role, feats) in sorted(lock.items()):
        node = by.get((name, c))
        have = set(feats.split(',')) - {''} if ' / ' not in feats else None
        p = {'crate': name, 'lock': vers, 'role': role, 'node': node['versions'] if node else None}
        if role == 'not_built':
            p['verdict'], p['reason'] = 'cannot_matter', 'not built for x86_64-unknown-linux-gnu'
        elif role == 'host':
            # Not linked, but it can generate linked code, and its build hash enters the metadata of its dependents.
            p['node'] = [host[name, c]] if (name, c) in host else None
            if p['node'] is None:
                p['verdict'], p['reason'] = 'unknown_host', 'build-time crate; no TypeId unit names its release in #115'
            elif p['node'] == [vers]:
                p['verdict'], p['reason'] = 'agrees_host', 'build-time crate; the release proven by TypeId'
            else:
                p['verdict'], p['reason'] = 'must_change_host', 'build-time crate; TypeId constants of #115 depend on its release'
        elif node is None:
            p['verdict'] = 'unknown'
            p['reason'] = ('#115 has other releases of this crate: ' + ', '.join('.'.join(map(str, x)) + '.x' for x in sorted(names[name]))
                           if names[name] else 'no Location, TypeId or dependency of a known crate names it')
        elif vers in node['versions']:
            sure = len(node['versions']) == 1 or not node['intermediate']
            p['verdict'] = 'agrees' if len(node['versions']) == 1 else 'compatible'
            p['reason'] = ('the release of #115' if len(node['versions']) == 1 else
                           'in the range that #115 allows' if sure else 'a release that the known crates of #115 accept')
        else:
            p['verdict'] = 'must_change'
            p['reason'] = 'proven by TypeId' if node['state'] == 'typeid' else 'refused by Location or dependency evidence'
            p['sources'] = {v: vendored(name, v) for v in node['versions']}
        if role == 'linked' and node and have is not None:
            allowed = set(node['on']) | set(node['open'])
            p['features_missing'] = sorted(set(node['on']) - have)
            p['features_excess'] = sorted(have - allowed)
            p['features_known'] = node['state'] in ('typeid', 'closed')
        packages.append(p)
    rows = []
    for r in table['rows']:
        k = r['crate'], bounds.compat(r['versions'][0])
        node = by.get(k) or {'versions': r['versions'], 'state': 'several_ranges', 'on': [], 'off': [], 'open': []}
        row = {'directory': r['directory'], 'crate': r['crate'], 'versions': node['versions'],
               'features': {'state': node['state'], 'on': node['on'], 'off': sorted(node['off']), 'open': node['open']}}
        if node.get('from_neighbours'):
            row['features']['from_neighbours'] = True
        if k in lock:
            row['lock'] = lock[k][1]
        else:
            row['lock'] = None
            row['needed_by'] = needed_by(man, by, k)
        rows.append(row)
    return {'graph': lines[0], 'problems': problems, 'narrowed': dropped, 'lock_packages': packages, 'node_rows': rows,
            'summary': {'lock': dict(sorted(collections.Counter(p['verdict'] for p in packages).items())),
                        'node_rows_absent_from_lock': sum(r['lock'] is None for r in rows),
                        'features': dict(sorted(collections.Counter(r['features']['state'] for r in rows).items()))}}


def host_units():
    """(crate, compat range) -> release, for build scripts, proc macros and their dependencies fixed by TypeId."""
    got = {}
    for name in bounds.UNITS:
        for line in (bounds.ITEMS / name).read_text().splitlines():
            f = line.split('\t')
            if not line.startswith('#') and len(f) > 5 and f[4] == 'host':
                if got.setdefault((f[1], bounds.compat(f[2])), f[2]) != f[2]:
                    raise ValueError(f'two host releases of {f[1]}')
    return got


def needed_by(man, by, k):
    """Known crates of #115 that always depend on crate k, with the features that are certain."""
    out = set()
    for r in by.values():
        ms = [m for _, m in bounds.forms(man, r['crate'], r['versions'])]
        if not all(ms) or r['state'] == 'typeid' and not ms:
            continue
        if all(any(p == k[0] and bounds.single_range(q) == k[1] for p, q in
                   bounds.requests(m, {f for f in r['on'] if f in bounds.declared(m)})[1]) for m in ms):
            out.add(r['node'])
    return sorted(out)


def dump(doc):
    out = ['{']
    for key, v in doc.items():
        if isinstance(v, list) and v and isinstance(v[0], dict):
            out.append(json.dumps(key) + ': [\n' + ',\n'.join(json.dumps(x) for x in v) + '\n],')
        else:
            out.append(json.dumps(key) + ': ' + json.dumps(v) + ',')
    return '\n'.join(out).rstrip(',') + '\n}\n'


def main():
    graph = HERE / 'hl-node-graph.tsv'
    if '--record' in sys.argv:
        graph.write_text(''.join('\t'.join(r) + '\n' for r in record()))
        return
    text = dump(join())
    if '--check' in sys.argv:
        ok = (HERE / 'join.json').read_text() == text
        head = graph.read_text().splitlines()[0].split('\t')[1]
        same = head == hashlib.sha256(LOCK.read_bytes()).hexdigest()
        print('join.json reproduced:', ok, '| lock file is the recorded one:', same)
        sys.exit(not ok)
    (HERE / 'join.json').write_text(text)
    print(json.dumps(json.loads(text)['summary']))


if __name__ == '__main__':
    main()
