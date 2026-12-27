#!/usr/bin/env python3
"""Check the 2026-12-11 node #115 module review record against the repository.

Static accounting only: recomputes the summary from review.json, checks that
every implementation path registered in research/components.json was reviewed
and exists, that the six newly registered crates sit where the review assigned
them, and that the README status table matches the record. Negative controls
must be rejected.
"""
import argparse
import copy
import json
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
GATES = ('mapped', 'built', 'behavior', 'identity')
SHORT = {'supported': 'supported', 'partially_supported': 'partial',
         'unsupported': 'unsupported', 'not_claimed': 'not claimed'}


def summarize(record):
    s = dict.fromkeys(('paths', 'built', 'no_manifest', 'tests_passed', 'tests_failed',
                       'crates_without_tests', 'claimed', 'supported'), 0)
    rows = {}
    for c in record['components']:
        if c['component'] == 'unregistered':
            continue
        crates = c['crates']
        g = c['gates']
        claimed = [k for k in GATES if g[k]['claimed']]
        row = {
            'paths': len(crates),
            'built': sum(x['build'] == 'pass' for x in crates),
            'no_manifest': sum(x.get('has_manifest') is False for x in crates),
            'tests_passed': sum(x.get('tests_passed') or 0 for x in crates),
            'tests_failed': sum(x.get('tests_failed') or 0 for x in crates),
            'crates_without_tests': sum(x['tests'] == 'none' for x in crates),
            'claimed': len(claimed),
            'supported': sum(g[k]['assessment'] == 'supported' for k in claimed),
        }
        for k, v in row.items():
            s[k] += v
        rows[c['component']] = (row, [SHORT[g[k]['assessment']] for k in GATES])
    return s, rows


def readme_rows(text):
    rows = {}
    section = text.split('## Component status', 1)[1].split('\n## ', 1)[0]
    for line in section.splitlines():
        cells = [x.strip() for x in line.strip().strip('|').split('|')]
        if len(cells) != 10 or not cells[0].startswith('`'):
            continue
        name = cells[0].strip('`')
        passed, failed = cells[4].split('/')
        rows[name] = ({'paths': int(cells[1]), 'built': int(cells[2]), 'no_manifest': int(cells[3]),
                       'tests_passed': int(passed), 'tests_failed': int(failed),
                       'crates_without_tests': int(cells[5])}, cells[6:10])
    return rows


def check(record, repo, readme):
    errors = []
    summary, rows = summarize(record)
    if summary != record['summary']:
        errors.append(f'summary mismatch: {summary} != {record["summary"]}')
    registry = json.loads((repo / 'research/components.json').read_text())['components']
    reviewed = {c['component']: {x['path'] for x in c['crates']} for c in record['components']}
    assigned = {}
    for c in record['components']:
        if c['component'] != 'unregistered':
            continue  # other reviewers' reassignment suggestions are advisory only
        for a in c.get('unregistered_crate_assignments', []):
            assigned[a['path']] = a['component']
    for comp in registry:
        for path in comp['implementation_paths']:
            if not (repo / path).is_dir():
                errors.append(f'missing path {path}')
            if path in reviewed.get(comp['id'], set()):
                continue
            if assigned.get(path) == comp['id']:
                continue
            errors.append(f'{comp["id"]}: {path} not reviewed')
    for path, owner in assigned.items():
        owners = [c['id'] for c in registry if path in c['implementation_paths']]
        if owners != [owner]:
            errors.append(f'{path}: registered under {owners}, review assigned {owner}')
    table = readme_rows(readme)
    if set(table) != set(rows):
        errors.append(f'README components {sorted(set(table) ^ set(rows))} differ')
    for name, (row, gates) in rows.items():
        if name in table:
            want = {k: row[k] for k in table[name][0]}
            if table[name] != (want, gates):
                errors.append(f'README row {name}: {table[name]} != {(want, gates)}')
    return errors


EXPECTED_README_MD_SHA256 = '299c29b02892ce634f16c59dfaf13f361206d35d30eb83032a864da23b454dcc'

def readme_md_exact_mismatch(value):
    import hashlib
    return None if hashlib.sha256(value).hexdigest() == EXPECTED_README_MD_SHA256 else 'README.md'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch(open(_exact_dir / 'README.md', 'rb').read()):
        raise AssertionError('README.md exact mismatch')
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--repo', type=Path, default=PACKET.parents[2])
    args = ap.parse_args()
    record = json.loads((PACKET / 'review.json').read_text())
    readme = (PACKET / 'README.md').read_text()
    errors = check(record, args.repo, readme)
    controls = []
    bad = copy.deepcopy(record)
    bad['summary']['supported'] += 1
    controls.append(('inflated supported-gate count', bad, readme))
    bad = copy.deepcopy(record)
    next(c for c in bad['components'] if c['component'] == 'storage')['crates'].pop()
    controls.append(('dropped reviewed crate', bad, readme))
    controls.append(('edited README row', record, readme.replace('| `consensus` | 20 |', '| `consensus` | 21 |')))
    for name, rec, text in controls:
        if not check(rec, args.repo, text):
            errors.append(f'negative control accepted: {name}')
    for e in errors:
        print('FAIL', e)
    if errors:
        return 1
    s = record['summary']
    print(f"PASS: {s['paths']} paths, {s['built']} built, {s['tests_passed']} Rust tests passed, "
          f"{s['tests_failed']} failed; {s['supported']}/{s['claimed']} claimed gates fully supported; "
          f'{len(controls)}/{len(controls)} negative controls rejected')
    return 0


if __name__ == '__main__':
    sys.exit(main())
