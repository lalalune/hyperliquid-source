#!/usr/bin/env python3
"""Register drop_in_place::<DepositOutput> at 0x44e1250 in the vaults shard (idempotent).

The four other masked copies (records.json unclaimed_other_copies) are not registered here.

Run from the repository root:
    python3 research/work-items/RE-001-i3925-vaults-deposit-output-drop/register.py
"""
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = 'research/work-items/RE-001-i3925-vaults-deposit-output-drop'
sys.path.insert(0, str(ROOT / 'tools'))
import vaults_registry_i3925 as vreg  # noqa: E402


def window(record, index):
    return {
        'id': record['id'],
        'label': ('vaults core::ptr::drop_in_place::<DepositOutput> (0xb0-byte value returned by the vault deposit '
                  'core and dropped by Vault::new; 25 variants, String/Vec<(String, u64)> payloads), 363 B'),
        'component': 'vaults', 'target': 'node115',
        'start': record['start'], 'end': record['end'],
        'target_body_sha256': record['target_body_sha256'],
        'source': {'path': PACKET + '/bodies.bin', 'encoding': 'binary', 'offset': record['body_offset'],
                   'body_sha256': record['body_sha256']},
        'source_kind': 'first-party clean-room rebuild',
        'boundary_basis': ('Complete node #115 .text FDE matched by a rustc 1.95.0 ThinLTO clean-room rebuild '
                           '(RE-001 vault-drop-glue workspace with the recovered DepositOutput layout); all 9 '
                           'relocations resolve (8 _rjem_sdallocx GOT, 1 jump table 0x7d0004) and the 24 jump-table '
                           'entries equal the rebuilt label offsets; the caller is Vault::new only (Refs #3925)'),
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
