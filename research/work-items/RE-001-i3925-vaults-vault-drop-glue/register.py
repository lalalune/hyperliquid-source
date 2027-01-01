#!/usr/bin/env python3
"""Register the five drop_in_place::<Vault> copies in the vaults shard (idempotent).

Run from the repository root:
    python3 research/work-items/RE-001-i3925-vaults-vault-drop-glue/register.py
"""
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = 'research/work-items/RE-001-i3925-vaults-vault-drop-glue'
sys.path.insert(0, str(ROOT / 'tools'))
import vaults_registry_i3925 as vreg  # noqa: E402


def window(record, index):
    return {
        'id': record['id'],
        'label': ('vaults core::ptr::drop_in_place::<Vault> (name, description, followers L1Map, relationship '
                  'child set), 367 B copy %s' % record['start_va']),
        'component': 'vaults', 'target': 'node115',
        'start': record['start'], 'end': record['end'],
        'target_body_sha256': record['target_body_sha256'],
        'source': {'path': PACKET + '/bodies.bin', 'encoding': 'binary', 'offset': record['body_offset'],
                   'body_sha256': record['body_sha256']},
        'source_kind': 'first-party clean-room rebuild',
        'boundary_basis': ('Complete node #115 .text FDE matched by a rustc 1.95.0 ThinLTO clean-room rebuild '
                           '(RE-007 batch-2 Vault workspace + B-tree consumers); the masked body occurs in .text '
                           'exactly at the five registered copies, and all eight relocations of every copy resolve '
                           'to the same destinations (Refs #3925)'),
        'evidence': PACKET + '/records.json',
        'relocations': {'path': PACKET + '/records.json', 'pointer': ['records', index, 'relocations']},
    }


def main():
    records = json.loads((ROOT / PACKET / 'records.json').read_text())['records']
    registered = vreg.load()['windows']
    todo = []
    for i, r in enumerate(records):
        if any(w['id'] != r['id'] and w['start'] < r['end'] and r['start'] < w['end'] for w in registered):
            continue
        if any(w['start'] < r['end'] and r['start'] < w['end'] for w in todo):
            continue
        todo.append(window(r, i))
    evidence = {PACKET + '/' + n: hashlib.sha256((ROOT / PACKET / n).read_bytes()).hexdigest()
                for n in ('records.json', 'bodies.bin')}
    replaced, added = vreg.upsert_windows(todo, evidence=evidence)
    print(len(todo), 'unclaimed of', len(records), 'records:', added, 'added,', replaced, 'replaced')


if __name__ == '__main__':
    main()
