#!/usr/bin/env python3
"""RE-002 #11387: collect the manifests that bounds.py reads. MIT. Offline; reads cached packages only.

For every release in the crate version table and every proven target unit, take the feature table and
the dependency list from the cached `.crate` archive, or from the cached sparse index when the archive is
not there. Releases found in neither are listed as absent.
"""
import glob
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tarfile
import tomllib

import bounds

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / 'research/work-items'


def with_build(features, names):
    """An optional build dependency is a feature too, unless the table names it with `dep:`."""
    explicit = {i[4:] for v in features.values() for i in v if i.startswith('dep:')}
    return {**{n: [] for n in names if n not in explicit}, **features}


def from_toml(doc):
    deps = []

    def section(table, target):
        for alias, d in (table or {}).items():
            d = {'version': d} if isinstance(d, str) else d
            deps.append([alias, d.get('package', alias), d.get('version', '*'), sorted(d.get('features', [])),
                         d.get('default-features', d.get('default_features', True)), d.get('optional', False), target])
    build = [a for t in [doc, *doc.get('target', {}).values()] for a, d in t.get('build-dependencies', {}).items()
             if isinstance(d, dict) and d.get('optional')]
    section(doc.get('dependencies'), None)
    for target, t in doc.get('target', {}).items():
        section(t.get('dependencies'), target)
    return {'features': with_build(doc.get('features', {}), build), 'deps': sorted(deps, key=json.dumps),
            'proc_macro': bool(doc.get('lib', {}).get('proc-macro') or doc.get('lib', {}).get('proc_macro'))}


def from_index(j):
    deps = [[d['name'], d.get('package') or d['name'], d['req'], sorted(d['features']), d['default_features'],
             d['optional'], d['target']] for d in j['deps'] if d['kind'] == 'normal']
    build = [d['name'] for d in j['deps'] if d['kind'] == 'build' and d['optional']]
    return {'features': with_build({**j['features'], **(j.get('features2') or {})}, build),
            'deps': sorted(deps, key=json.dumps),
            'proc_macro': None}


def main():
    wanted = set()
    for r in json.loads((ITEMS / 'RE-002-i11387-crate-version-table/table.json').read_text())['rows']:
        wanted |= {(r['crate'], v) for v in r['versions']}
    for p in ('RE-002-node115-cargo-metadata-oracle/node-units.tsv', 'RE-002-i11389-typeid-lockfile-graph/units.tsv',
              'RE-002-i11387-typeid-version-rows/units.tsv',
              'RE-002-i11389-typeid-http-stack/units.tsv',
              'RE-002-i11387-typeid-version-rows/units-w2.tsv'):
        for line in (ITEMS / p).read_text().splitlines():
            f = line.split('\t')
            if not line.startswith('#') and len(f) > 5 and f[4] == 'rel' and '@' not in f[2]:
                wanted.add((f[1], f[2]))
    roots = [ROOT / 'work/crates'] + [Path(p) for p in glob.glob(os.path.expanduser('~/.cargo/registry/cache/*'))
                                      + glob.glob('/usr/local/cargo/registry/cache/*')]
    index = {}
    for root in glob.glob(os.path.expanduser('~/.cargo/registry/index/*/.cache')):
        for f in Path(root).rglob('*'):
            if f.is_file():
                for part in f.read_bytes().split(b'\0'):
                    if part.startswith(b'{"name"'):
                        j = json.loads(part)
                        index[j['name'], j['vers']] = j
    out, absent = {}, []
    for name, vers in sorted(wanted):
        key = f'{name}-{vers}'
        crate = next((r / f'{key}.crate' for r in roots if (r / f'{key}.crate').exists()), None)
        if crate:
            data = crate.read_bytes()
            with tarfile.open(crate) as t:
                rec = from_toml(tomllib.loads(t.extractfile(f'{key}/Cargo.toml').read().decode()))
            rec.update(source='archive', sha256=hashlib.sha256(data).hexdigest())
            j = index.get((name, vers))
            if j and j['cksum'] != rec['sha256']:
                sys.exit(f'{key}: archive differs from the index checksum')
            rec['index_checksum'] = bool(j)
        elif (name, vers) in index:
            j = index[name, vers]
            rec = from_index(j)
            rec.update(source='index', sha256=j['cksum'], index_checksum=True)
        else:
            absent.append(key)
            continue
        out[key] = rec
    # A release without a manifest is taken to have the facts that the nearest archives below and
    # above it share, if one of them is in the same compatible range.
    near, archives = {}, {}
    for root in roots:
        for f in root.glob('*.crate'):
            m = re.fullmatch(r'(.+?)-(\d+\.\d.*)', f.stem)
            if m and '-' not in m[2] and f.stat().st_size:
                archives.setdefault(m[1], {})[m[2]] = f
    for key in absent:
        name, vers = next((n, v) for n, v in wanted if f'{n}-{v}' == key)
        have = sorted(archives.get(name, ()), key=bounds.parse)
        low = [v for v in have if bounds.parse(v) < bounds.parse(vers)]
        high = [v for v in have if bounds.parse(v) > bounds.parse(vers)]
        two = low[-1:] + high[:1]
        if any(bounds.compat(v) == bounds.compat(vers) for v in two):
            near[key] = [f'{name}-{v}' for v in two]
            for v in two:
                if f'{name}-{v}' not in out:
                    data = archives[name][v].read_bytes()
                    with tarfile.open(archives[name][v]) as t:
                        rec = from_toml(tomllib.loads(t.extractfile(f'{name}-{v}/Cargo.toml').read().decode()))
                    out[f'{name}-{v}'] = {**rec, 'source': 'archive', 'sha256': hashlib.sha256(data).hexdigest(),
                                          'index_checksum': False}
    doc = {'absent': absent, 'manifests': out}
    # Crates between the rows: every indexed release in the ranges that the manifests above ask for.
    macro = {}
    for root in roots:
        for f in root.glob('*.crate'):
            name = re.match(r'(.+?)-\d+\.\d', f.name)[1]
            if name not in macro and f.stat().st_size:
                with tarfile.open(f) as t:
                    macro[name] = from_toml(tomllib.loads(t.extractfile(f.stem + '/Cargo.toml').read().decode()))['proc_macro']
    by_name = {}
    for name, vers in index:
        by_name.setdefault(name, []).append(vers)
    seen = {(n, bounds.compat(v)) for n, v in wanted}
    todo, middle = list(out.values()), {}
    while todo:
        for _, package, req, _, _, _, target in todo.pop()['deps']:
            c = bounds.single_range(req)
            if bounds.cfg(target) is not True or c is None or (package, c) in seen or macro.get(package) is not False:
                continue
            fit = [v for v in by_name.get(package, ()) if '-' not in v.split('+')[0] and bounds.compat(v) == c]
            if not fit:
                continue
            seen.add((package, c))
            middle[package, c] = sorted(fit, key=bounds.parse)
            for v in fit:
                j = index[package, v]
                out[f'{package}-{v}'] = {**from_index(j), 'proc_macro': False, 'source': 'index', 'sha256': j['cksum'],
                                         'index_checksum': True}
                todo.append(out[f'{package}-{v}'])
    first = {}
    for k, v in out.items():  # releases with the same manifest facts are stored once
        if v['source'] == 'index':
            body = json.dumps([v['features'], v['deps']], sort_keys=True) + k.rpartition('-')[0]
            if body in first:
                out[k] = first[body]
            else:
                first[body] = k
    doc['intermediates'] = [[n, list(c), v] for (n, c), v in sorted(middle.items())]
    print(len(middle), 'intermediate crates')
    lines = ',\n'.join(json.dumps(k, sort_keys=True) + ':' + json.dumps(v, sort_keys=True, separators=(',', ':')) for k, v in out.items())
    (HERE / 'manifests.json').write_text('{"absent":' + json.dumps(absent, sort_keys=True) + ',\n"neighbours":' + json.dumps(near, sort_keys=True)
                                         + ',\n"intermediates":'
                                         + json.dumps(doc['intermediates'], sort_keys=True) + ',\n"manifests":{\n' + lines + '\n}}\n')
    print(len(out), 'manifests,', len(absent), 'absent:', ' '.join(absent))


if __name__ == '__main__':
    main()
