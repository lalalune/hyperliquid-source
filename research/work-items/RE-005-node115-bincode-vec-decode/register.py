#!/usr/bin/env python3
"""Add this packet's windows to the registries in the current checkout. Idempotent.

Run from the repository root: python3 research/work-items/RE-005-node115-bincode-vec-decode/register.py
A window whose interval another registered window already covers is skipped and
reported; nothing is overwritten.
"""
import hashlib
import json
from pathlib import Path
import sys

PACKET = 'research/work-items/RE-005-node115-bincode-vec-decode'
CRATE = 'src/node115-bincode-container-codec'
COMPONENT = 'serialization'


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    records = json.loads(Path(PACKET, 'records.json').read_text(encoding="utf-8"))['records']
    registry_path = Path('research/byte-windows.json')
    registry = json.loads(registry_path.read_text(encoding="utf-8"))
    for name in ('records.json', 'rebuilt.hex'):
        registry['evidence_sha256'][f'{PACKET}/{name}'] = sha(f'{PACKET}/{name}')
    ids = {r['id'] for r in records}
    kept = [w for w in registry['windows'] if w['id'] not in ids]
    taken = sorted((w['start'], w['end'], w['id']) for w in kept if w['target'] == 'node115')
    added = skipped = 0
    for index, rec in enumerate(records):
        clash = [t for t in taken if t[0] < rec['end'] and rec['start'] < t[1]]
        if clash:
            print(f"skip {rec['id']}: interval already registered as {clash[0][2]}", file=sys.stderr)
            skipped += 1
            continue
        kept.append({
            'id': rec['id'], 'label': rec['label'], 'component': COMPONENT, 'target': 'node115',
            'start': rec['start'], 'end': rec['end'], 'target_body_sha256': rec['target_body_sha256'],
            'source': {'path': f'{PACKET}/rebuilt.hex', 'encoding': 'hex', 'offset': rec['source_offset'],
                       'length': rec['bytes'], 'body_sha256': rec['source_body_sha256']},
            'source_kind': 'first-party clean-room rebuild',
            'boundary_basis': 'Complete #115 .eh_frame .text FDE; every relocated field resolved to its '
                              'linked destination',
            'evidence': f'{PACKET}/records.json',
            'relocations': ({'path': f'{PACKET}/records.json', 'pointer': ['records', index, 'relocations']}
                            if rec['relocations'] else None)})
        added += 1
    registry['windows'] = kept
    registry_path.write_text(json.dumps(registry, separators=(',', ':'), ensure_ascii=False) + '\n', encoding="utf-8")

    components_path = Path('research/components.json')
    components = json.loads(components_path.read_text(encoding="utf-8"))
    owner = next(c for c in components['components'] if c['id'] == COMPONENT)
    if CRATE not in owner['implementation_paths']:
        owner['implementation_paths'].append(CRATE)
    components_path.write_text(json.dumps(components, indent=2, ensure_ascii=False) + '\n', encoding="utf-8")
    print(f'registered {added} windows, skipped {skipped}')


if __name__ == '__main__':
    main()
