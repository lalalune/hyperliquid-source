#!/usr/bin/env python3
"""Register the three e/x/d unit-enum serde_json Serialize windows in the vaults shard (idempotent).

Run from the repository root:
    python3 research/work-items/RE-001-i3925-vaults-mode-enum-json/register.py
"""
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = 'research/work-items/RE-001-i3925-vaults-mode-enum-json'
sys.path.insert(0, str(ROOT / 'tools'))
import vaults_registry_i3925 as vreg  # noqa: E402


def window(record, index):
    return {
        'id': record['id'],
        'label': ('vaults serde_json Serialize of the e/x/d unit enum written under key m by caller ' +
                  record['caller_window'] + ', ' + record['start_va']),
        'component': 'vaults', 'target': 'node115',
        'start': record['start'], 'end': record['end'],
        'target_body_sha256': record['target_body_sha256'],
        'source': {'path': PACKET + '/bodies.bin', 'encoding': 'binary', 'offset': record['body_offset'],
                   'body_sha256': record['body_sha256']},
        'source_kind': 'first-party clean-room rebuild',
        'boundary_basis': ('Complete node #115 .text FDE matched by a rustc 1.95.0 ThinLTO + tikv-jemallocator '
                           'serde_json clean-room rebuild; masked occurrence in .text whose .rodata literals equal the rebuilt e/x/d (Refs #3925)'),
        'evidence': PACKET + '/records.json',
        'relocations': {'path': PACKET + '/records.json', 'pointer': ['records', index, 'relocations']},
    }


def main():
    records = json.loads((ROOT / PACKET / 'records.json').read_text())['records']
    registered = vreg.load()['windows']
    todo = [window(r, i) for i, r in enumerate(records)
            if not any(w['id'] != r['id'] and w['start'] < r['end'] and r['start'] < w['end'] for w in registered)]
    evidence = {PACKET + '/' + n: hashlib.sha256((ROOT / PACKET / n).read_bytes()).hexdigest()
                for n in ('records.json', 'bodies.bin')}
    replaced, added = vreg.upsert_windows(todo, evidence=evidence)
    print(len(todo), 'unclaimed of', len(records), 'records:', added, 'added,', replaced, 'replaced', flush=True)


if __name__ == '__main__':
    main()
