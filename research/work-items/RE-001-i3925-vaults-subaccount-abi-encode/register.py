#!/usr/bin/env python3
"""Register 0x44e8140 (ethers-core AbiEncode::encode monomorph) as dependency code (idempotent).

Run from the repository root:
    python3 research/work-items/RE-001-i3925-vaults-subaccount-abi-encode/register.py
"""
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = 'research/work-items/RE-001-i3925-vaults-subaccount-abi-encode'
SHARD = 'research/byte-windows/dep-vendored-crates-06.json'
sys.path.insert(0, str(ROOT / 'tools'))
import vaults_registry_i3925 as vreg  # noqa: E402


def window(record, index):
    return {
        'id': record['id'],
        'label': ('ethers-core (2.0.14) <(String, Address, u64, u64) as AbiEncode>::encode (ethabi 18.0.0 Token '
                  'vec + encoder::encode), callee of vaults new_sub_account_user %s' % record['start_va']),
        'component': 'foundation', 'target': 'node115',
        'dependency': 'vendored-crates', 'dependency_identity': 'vendored-crates:ethers-core',
        'start': record['start'], 'end': record['end'],
        'target_body_sha256': record['target_body_sha256'],
        'source': {'path': PACKET + '/bodies.bin', 'encoding': 'binary', 'offset': record['body_offset'],
                   'length': record['size'], 'body_sha256': record['body_sha256']},
        'source_kind': 'published-crate rebuild',
        'boundary_basis': ('Complete node #115 .text FDE matched by a rustc 1.95.0 ThinLTO ethers-core 2.0.14 / '
                           'ethabi 18.0.0 rebuild; relocation-qualified, the masked body occurs once in .text and '
                           'every relocation resolves to the registered callee of the same name (Refs #3925)'),
        'evidence': PACKET + '/records.json',
        'relocations': {'path': PACKET + '/records.json', 'pointer': ['records', index, 'relocations']},
    }


def main():
    records = json.loads((ROOT / PACKET / 'records.json').read_text(encoding="utf-8"))['records']
    registered = vreg.load()['windows']
    todo = [window(r, i) for i, r in enumerate(records)
            if not any(w['id'] != r['id'] and w['start'] < r['end'] and r['start'] < w['end'] for w in registered)]
    evidence = {PACKET + '/' + n: hashlib.sha256((ROOT / PACKET / n).read_bytes()).hexdigest()
                for n in ('records.json', 'bodies.bin')}
    replaced, added = vreg.upsert_windows(todo, shard=SHARD, evidence=evidence)
    print(len(todo), 'unclaimed of', len(records), 'records:', added, 'added,', replaced, 'replaced')


if __name__ == '__main__':
    main()
