#!/usr/bin/env python3
"""RE-002 #11387: check a Cargo.lock against the #115 crate version table.

MIT. Offline. For each of the 131 z_vendor directories in table.json:

- `match`: the lock has the crate at a version in the row's set;
- `conflict`: the row has a version set and the lock has the crate, but at no
  version in the set (a lock pin #115's Location evidence rules out among the
  tested releases);
- `missing`: the row has a version set and the lock lacks the crate;
- `unconstrained`: the row's status is unknown (the lock version is reported).

Rows sharing a crate (hashbrown-0.15.2, hashbrown-0.16.1) are judged separately,
so a lock must carry each such release. Prints one line per non-match and a
summary; `--json` prints the full result. Exit status 0 means the check ran; use
`--strict` to exit 1 on any conflict.
"""
import argparse
import json
from pathlib import Path
import tomllib

HERE = Path(__file__).resolve().parent


def lock_versions(path):
    out = {}
    for p in tomllib.loads(Path(path).read_text())['package']:
        out.setdefault(p['name'], set()).add(p['version'])
    return out


def check(table, locked):
    result = []
    for r in table['rows']:
        have = sorted(locked.get(r['crate'], ()))
        if r['status'] == 'unknown':
            verdict = 'unconstrained'
        elif not have:
            verdict = 'missing'
        elif set(have) & set(r['versions']):
            verdict = 'match'
        else:
            verdict = 'conflict'
        result.append({'directory': r['directory'], 'crate': r['crate'], 'status': r['status'],
                       'versions': r['versions'], 'lock': have, 'verdict': verdict})
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('lock')
    ap.add_argument('--json', action='store_true')
    ap.add_argument('--strict', action='store_true')
    args = ap.parse_args()
    table = json.loads((HERE / 'table.json').read_text())
    result = check(table, lock_versions(args.lock))
    counts = {}
    for r in result:
        counts[r['verdict']] = counts.get(r['verdict'], 0) + 1
    if args.json:
        print(json.dumps({'lock': args.lock, 'counts': counts, 'rows': result}, indent=1, sort_keys=True))
    else:
        for r in result:
            if r['verdict'] in ('conflict', 'missing'):
                print(r['verdict'].upper(), r['directory'], 'table', ','.join(r['versions']),
                      'lock', ','.join(r['lock']) or '-')
        print('SUMMARY', json.dumps(dict(sorted(counts.items())), sort_keys=True))
    return 1 if args.strict and counts.get('conflict') else 0


if __name__ == '__main__':
    raise SystemExit(main())
