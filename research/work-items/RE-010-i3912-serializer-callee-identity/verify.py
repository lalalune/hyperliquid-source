#!/usr/bin/env python3
"""Recheck table.json against node #115, the RE-010 serializer record and the registry, without compiling.

What needs the 13 builds (which compiled functions agree with which #115 FDE) is in table.json and offline.log;
everything else is re-derived here: the record's call operand, the #115 destination, its FDE size and SHA-256,
the registry identification of 0x50ba9f0 / 0x469a670, and that no withdrawn record is registered from RE-010.
Three mutation controls must be rejected.
"""
import copy
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PACKET = ROOT / 'research/work-items/RE-010-alt-action-serializers'
sys.path[:0] = [str(PACKET), str(ROOT / 'tools')]
import rebuild as R  # noqa: E402
from byte_progress import load_registry  # noqa: E402

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def digest(data):
    return hashlib.sha256(data).hexdigest()


def check(table, image, records, windows):
    """Return a list of problems; empty when the table holds."""
    problems = []
    if table['target_sha256'] != SHA or digest(image.data) != SHA:
        problems.append('target digest')
    if table['comparison_sha256'] != digest((PACKET / 'comparison.json').read_bytes()):
        problems.append('RE-010 comparison.json changed since the census; rerun census.py --build')
    by_start = {w['start']: w for w in windows}
    for address, ident in table['registry_identified'].items():
        w = by_start.get(int(address, 16))
        if not w or w['id'] != ident['window'] or w['source']['path'].startswith(R.REL + '/'):
            problems.append(f'{address}: registry identification {ident["window"]} missing')
    counts = {}
    for row in table['rows']:
        counts[row['verdict']] = counts.get(row['verdict'], 0) + 1
        r = records[row['index']]
        start = int(row['start'], 16)
        if (r['start'], r['end'], r['symbol'], r['source_body_sha256']) != (
                start, int(row['end'], 16), row['symbol'], row['source_body_sha256']):
            problems.append(f'{row["start"]}: record differs')
            continue
        fields = {f['offset']: (f, w) for f, w in zip(r['relocations'], r['refers'])}
        for site in row['sites']:
            f, w = fields.get(site['offset'], (None, None))
            callee = int(site['target_callee'], 16)
            if not f or f['kind'] != R.PLT32 or w != ['symbol', site['source_callee']]:
                problems.append(f'{row["start"]}+{site["offset"]}: no call to {site["source_callee"]}')
            elif image.operand(start, site['offset']) != callee:
                problems.append(f'{row["start"]}+{site["offset"]}: #115 calls another address')
            elif (image.ends.get(callee, callee) - callee != site['target_callee_size']
                  or digest(image.body(callee)) != site['target_callee_sha256']):
                problems.append(f'{row["start"]}+{site["offset"]}: callee FDE differs')
            if site['source_callee'] in site['target_identified_as'] or not site['target_identified_as']:
                problems.append(f'{row["start"]}+{site["offset"]}: not a callee of another identity')
        if (row['verdict'] == 'kept-with-alternative') != bool(row['alternatives']):
            problems.append(f'{row["start"]}: verdict and alternatives disagree')
        payload = R.own(row['symbol']) and row['basis'] == 'literals'
        if not row['alternatives'] and row['verdict'] != ('kept-callee-differs' if payload else 'withdrawn'):
            problems.append(f'{row["start"]}: verdict')
        w = by_start.get(start)
        mine = w and w['source']['path'].startswith(R.REL + '/')
        if row['verdict'] == 'withdrawn' and mine:
            problems.append(f'{row["start"]}: withdrawn record still registered from RE-010')
        if row['verdict'] == 'kept-callee-differs' and mine and R.DIFFERS not in w['label']:
            problems.append(f'{row["start"]}: kept record lacks the callee label')
    for verdict in ('withdrawn', 'kept-with-alternative', 'kept-callee-differs'):
        if counts.get(verdict, 0) != table['totals'].get(verdict, 0):
            problems.append(f'{verdict} count')
    return problems


def main():
    table = json.loads((HERE / 'table.json').read_text())
    image = R.Image(R.NODE.read_bytes())
    records = json.loads((PACKET / 'comparison.json').read_text())['records']
    windows = [w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115']
    problems = check(table, image, records, windows)
    for p in problems:
        print('FAIL', p)
    R.require(not problems, f'{len(problems)} problems')

    # Mutation controls: each must be rejected.
    row = next(r for r in table['rows'] if r['verdict'] == 'withdrawn')
    swapped = copy.deepcopy(table)
    site = next(r for r in swapped['rows'] if r['start'] == row['start'])['sites'][0]
    site['source_callee'] = site['target_identified_as'][0]
    shifted = copy.deepcopy(table)
    next(r for r in shifted['rows'] if r['start'] == row['start'])['sites'][0]['target_callee'] = hex(
        int(row['sites'][0]['target_callee'], 16) + 16)
    start = int(row['start'], 16)
    readded = windows + [dict(id='control', start=start, end=int(row['end'], 16), target='node115',
                              source=dict(path=R.REL + '/bodies.bin'))]
    controls = dict(swapped_callee=check(swapped, image, records, windows),
                    shifted_destination=check(shifted, image, records, windows),
                    withdrawn_registered=check(table, image, records, readded))
    for name, found in controls.items():
        R.require(found, f'control {name} was not rejected')
        print(f'control {name}: rejected ({found[0]})')
    mine = [r for r in table['rows'] if r['window'] and r['window']['source'].startswith(R.REL + '/')]
    print(json.dumps(dict(records=table['records'], rows=len(table['rows']), **table['totals'],
                          withdrawn_from_re010=sum(r['verdict'] == 'withdrawn' for r in mine),
                          withdrawn_from_re010_bytes=sum(r['size'] for r in mine if r['verdict'] == 'withdrawn'),
                          labelled_in_re010=sum(r['verdict'] == 'kept-callee-differs' for r in mine),
                          sites=sum(len(r['sites']) for r in table['rows'])), sort_keys=True))
    print('OK')


if __name__ == '__main__':
    main()
