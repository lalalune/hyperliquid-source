#!/usr/bin/env python3
"""Check that the windows withdrawn from 21befe919 carry no node-placed relocation credit.

Reads ids.json next to this file and the live registry (research/byte-windows.json plus shards).
Runs on a fresh shallow checkout: it needs no git history. Exit status 1 on any violation.
"""
import json, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402


def check(registry=None):
    doc = json.loads((HERE / 'ids.json').read_text(encoding="utf-8"))
    reg = registry if registry is not None else byte_progress.load_registry(ROOT)
    live = {w['id']: w for w in reg['windows']}
    packets = set(doc['withdrawn_packets'])

    def placed(w):
        path = w.get('source', {}).get('path', '')
        parts = path.split('/')
        return path.endswith('/linked-code.bin') and len(parts) > 2 and parts[2] in packets

    errors = []
    kept = changed = 0
    for r in doc['restored'] + doc['readded']:
        w = live.get(r['id'])
        if w is None:
            errors.append('missing ' + r['id'])
        elif placed(w):
            errors.append('placed again ' + r['id'])
        elif w['source'].get('body_sha256') == r['source_body_sha256']:
            kept += 1
        else:
            changed += 1
    for r in doc['dropped']:
        if r['id'] in live:
            errors.append('dropped id present ' + r['id'])
    stray = sorted(w['id'] for w in live.values() if placed(w))
    errors += ['placed source ' + i for i in stray]
    restored_raw_equal = sum(r['source_body_sha256'] == r['target_body_sha256'] for r in doc['restored'])
    return dict(restored=len(doc['restored']), readded=len(doc['readded']), dropped=len(doc['dropped']),
                unchanged=kept, changed_since=changed, restored_raw_equal=restored_raw_equal,
                withdrawn_packets=len(packets), errors=errors)


if __name__ == '__main__':
    out = check()
    print(json.dumps(out, indent=1))
    sys.exit(1 if out['errors'] else 0)
