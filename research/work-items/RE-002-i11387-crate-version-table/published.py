#!/usr/bin/env python3
"""RE-002 #11387: score every published release of the crates the table could not place.

MIT. Static and offline: this file reads local copies and downloads nothing.

    python3 published.py DIR            # requires published.json to be reproduced byte for byte
    python3 published.py DIR --write    # regenerates it

DIR/index/<crate> is the crates.io sparse index file of a crate and
DIR/crates/<crate>-<version>.crate its archives (README.md has the fetch commands).
Every archive must have the SHA-256 its index line gives, and every release in the
index must be present.

`agreeing` counts positions under the tab-aware rule of `fits_line`, `raw_agreeing`
under the rule of RE-002-node115-data-objects/versions.py alone.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
import tarfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-002-node115-data-objects'))
import scan  # noqa: E402
import versions  # noqa: E402

# The nine unknown rows of the first table, and alloy-eips, whose exact row the
# alloy-consensus result contradicts.
CRATES = ('alloy-consensus', 'alloy-eips', 'alloy-rlp', 'bzip2-sys', 'ethabi', 'impl-serde',
          'jsonrpsee-core', 'native-tls', 'openssl-sys', 'ruint')
# (crate, release, dependency): the requirement a placed crate puts on an unplaced one.
# The release is the exact row of the first table.
PARENTS = (('ethers-core', '2.0.14', 'ethabi'), ('openssl', '0.10.73', 'openssl-sys'),
           ('primitive-types', '0.12.2', 'impl-serde'))
# The same between two crates scored here; it is read from every fitting release.
SCORED_PARENTS = (('alloy-consensus', 'alloy-eips'), ('alloy-consensus', 'alloy-rlp'))


def need(ok, why):
    if not ok:
        raise ValueError(why)


def fits_line(line, column):
    """Whether a token starts at a Location column, counted either way rustc counts it.

    rustc writes the display column, with a tab four wide, when it has the text of
    the source file, and the plain character column for a body it instantiates from
    another crate's metadata. One unmodified file therefore yields both (tab_probe.py).
    """
    return versions.token_starts(line, column) or versions.token_starts(line.replace('\t', '    '), column)


def agreeing(lines_of, pos, rule):
    good = 0
    for name, line, column in pos:
        lines = lines_of(name)
        good += line <= len(lines) and rule(lines[line - 1], column)
    return good


def directory_lines(root):
    cache = {}

    def lines_of(name):
        if name not in cache:
            path = Path(root) / name
            cache[name] = path.read_text(encoding='utf8').split('\n') if path.is_file() else []
        return cache[name]
    return lines_of


def archive_lines(path, prefix, names):
    found = {}
    with tarfile.open(path) as tar:
        for member in tar:
            name = member.name.removeprefix(prefix + '/')
            if member.isfile() and name in names:
                found[name] = tar.extractfile(member).read().decode('utf8').split('\n')
    return lambda name: found.get(name, [])


def index(root, crate):
    rows = [json.loads(line) for line in (root / 'index' / crate).read_text(encoding='utf8').splitlines() if line]
    need(rows and all(r['name'] == crate for r in rows), f'index of {crate}')
    return {r['vers']: r for r in rows}


def requirement(row, name):
    found = {d['req'] for d in row['deps'] if (d.get('package') or d['name']) == name and d['kind'] == 'normal'}
    need(len(found) == 1, f"{row['name']} {row['vers']}: one requirement on {name}")
    return found.pop()


def semver_key(v):
    core = re.match(r'(\d+)\.(\d+)\.(\d+)', v)
    return (tuple(int(x) for x in core.groups()) if core else (0, 0, 0), v)


def derive(root):
    found = versions.positions(scan.Node())
    crates, indexes = {}, {}
    for crate in CRATES:
        pos = sorted(found[crate])
        names = {name for name, _, _ in pos}
        indexes[crate] = index(root, crate)
        releases = {}
        for ver in sorted(indexes[crate], key=semver_key):
            path = root / 'crates' / f'{crate}-{ver}.crate'
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            need(digest == indexes[crate][ver]['cksum'], f'archive digest: {path.name}')
            lines_of = archive_lines(path, f'{crate}-{ver}', names)
            releases[ver] = {'sha256': digest, 'agreeing': agreeing(lines_of, pos, fits_line),
                             'raw_agreeing': agreeing(lines_of, pos, versions.token_starts)}
        crates[crate] = {'positions': len(pos), 'releases': releases,
                         'fits': [v for v in releases if releases[v]['agreeing'] == len(pos)]}
    requirements = []
    for parent, ver, dep in PARENTS:
        row = index(root, parent)[ver]
        requirements.append({'parent': parent, 'releases': {ver: requirement(row, dep)}, 'crate': dep})
    for parent, dep in SCORED_PARENTS:
        requirements.append({'parent': parent, 'crate': dep, 'releases': {
            v: requirement(indexes[parent][v], dep) for v in crates[parent]['fits']}})
    return {'target_sha256': scan.SHA256, 'crates': crates, 'requirements': requirements}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('sources', type=Path)
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    result = derive(args.sources)
    data = (json.dumps(result, indent=1, sort_keys=True) + '\n').encode()
    out = HERE / 'published.json'
    if args.write:
        out.write_bytes(data)
    need(out.read_bytes() == data, 'published.json drift')
    for crate, row in result['crates'].items():
        best = max(row['releases'].values(), key=lambda r: r['raw_agreeing'])['raw_agreeing']
        print(f"{crate}: {len(row['releases'])} releases, {row['positions']} positions, best without tabs {best}, "
              f"fits {', '.join(row['fits']) or 'none'}")
    print('PASS', hashlib.sha256(data).hexdigest())


if __name__ == '__main__':
    main()
