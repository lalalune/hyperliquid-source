#!/usr/bin/env python3
"""Bounded upper vaults denominator audit, not a reconstruction comparator."""
import argparse
import collections
import csv
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
V = runpy.run_path(str(ROOT / 'research/work-items/RE-001-i3925-vaults-owner-ledger/verify.py'))
LEDGER = ROOT / 'research/work-items/RE-001-i3925-vaults-owner-ledger/ledger.tsv'

def registrations():
    out = []
    for p in [ROOT / 'research/byte-windows.json', *sorted((ROOT / 'research/byte-windows').glob('*.json'))]:
        for w in json.loads(p.read_text()).get('windows', []):
            if w.get('target') == 'node115':
                out.append(dict(id=w['id'], start=w['start'], end=w['end'],
                                target_body_sha256=w['target_body_sha256'],
                                component=w['component'], dependency=w.get('dependency'),
                                comparison_mode=w.get('comparison_mode'),
                                registry=str(p.relative_to(ROOT))))
    return out

def classify(s, e, windows):
    overlaps = [w for w in windows if w['start'] < e and s < w['end']]
    exact = [w for w in overlaps if (w['start'], w['end']) == (s, e)
             and w['comparison_mode'] != 'extent-mismatch']
    return ('exact-registration' if exact else 'overlap-only' if overlaps else 'unregistered'), overlaps

EXPECTED_STALE_SNAPSHOT_NEGATIVE_LOG_EXACT = ['Traceback (most recent call last):', '  File "/workspace/workers/vaults-3925-b/research/work-items/RE-001-i3925-upper-residual-census/verify.py", line 108, in <module>', '    main()', '  File "/workspace/workers/vaults-3925-b/research/work-items/RE-001-i3925-upper-residual-census/verify.py", line 85, in main', "    assert doc == json.loads((HERE/'records.json').read_text())", '           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^', 'AssertionError']

def stale_snapshot_negative_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_STALE_SNAPSHOT_NEGATIVE_LOG_EXACT else 'stale-snapshot-negative.log'

EXPECTED_REPRODUCE_LOG_EXACT = ['python3 tools/reproduce.py', 'SHA-256 OK: artifacts/keys/pub_key.asc', 'SHA-256 OK: artifacts/node/115/hl-node', 'SHA-256 OK: artifacts/node/115/hl-node.asc', 'SHA-256 OK: artifacts/node/115/node_metadata.json', 'SHA-256 OK: artifacts/visor/captured/hl-visor', 'SHA-256 OK: artifacts/visor/captured/hl-visor.asc', 'Valid signature: artifacts/node/115/hl-node', 'Valid signature: artifacts/visor/captured/hl-visor', 'Pinned upstream binary, signature and public key match.', 'Reproduced hl-node-115 inventory.', 'Reproduced hl-visor inventory.']

def reproduce_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_REPRODUCE_LOG_EXACT else 'reproduce.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if stale_snapshot_negative_log_exact_mismatch(open(_exact_dir / 'stale-snapshot-negative.log').read().splitlines()):
        raise AssertionError('stale-snapshot-negative.log exact mismatch')
    if reproduce_log_exact_mismatch(open(_exact_dir / 'reproduce.log').read().splitlines()):
        raise AssertionError('reproduce.log exact mismatch')
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--builds', action='store_true')
    ap.add_argument('--current', action='store_true')
    args = ap.parse_args()
    rows = [r for r in csv.DictReader(LEDGER.open(), delimiter='\t')
            if int(r['start'], 16) >= 0x3800000 and r['owner'] == 'vaults'
            and r['class'] in ('body', 'derive', 'decoder')]
    live_before = registrations()
    if args.write:
        windows = [w for w in live_before if any(w['start'] < int(r['end'],16)
                    and int(r['start'],16) < w['end'] for r in rows)]
        (HERE / 'registry-snapshot.json').write_text(json.dumps(windows, indent=2)+'\n')
    windows = json.loads((HERE / 'registry-snapshot.json').read_text())
    records, controls = [], 0
    for r in rows:
        s,e = int(r['start'],16),int(r['end'],16)
        assert V['check'](r), r
        assert not V['check'](dict(r,end=hex(e+1)))
        controls += 1
        for token in r['evidence'].split(';'):
            if not token.startswith('registry:'):
                assert not V['holds'](s,V['shifted'](token)), (s,token)
                controls += 1
        status,hits = classify(s,e,windows)
        for w in hits:
            assert hashlib.sha256(V['read'](w['start'],w['end']-w['start'])).hexdigest() == w['target_body_sha256']
        records.append(dict(start=s,end=e,bytes=e-s,kind=r['class'],evidence=r['evidence'],
                            body_sha256=hashlib.sha256(V['read'](s,e-s)).hexdigest(),
                            status=status,registrations=[w['id'] for w in hits],
                            historical_compared=r['compared']))
    # Reject adjacency as overlap; do not promote partial or unequal-extent candidates.
    fake=dict(start=100,end=200,comparison_mode=None)
    assert classify(200,300,[fake])[0]=='unregistered'
    assert classify(99,200,[fake])[0]=='overlap-only'
    assert classify(100,200,[dict(fake,comparison_mode='extent-mismatch')])[0]=='overlap-only'
    assert classify(100,200,[fake])[0]=='exact-registration'
    controls += 3
    counts = collections.defaultdict(lambda:dict(functions=0,bytes=0))
    for r in records:
        counts[r['status']]['functions']+=1
        counts[r['status']]['bytes']+=r['bytes']
    doc=dict(target_sha256=V['SHA'],ledger_sha256=hashlib.sha256(LEDGER.read_bytes()).hexdigest(),
             scope='upper-half body/derive/decoder rows of historical owner ledger; incomplete candidate set',
             counts=dict(counts),negative_controls=controls,records=records,new_byte_credit=0)
    if args.write:
        (HERE/'records.json').write_text(json.dumps(doc,indent=2)+'\n')
    assert doc == json.loads((HERE/'records.json').read_text())
    print('Node #115',V['SHA'])
    print('Candidate FDEs',len(records),'counts',dict(counts),'negative controls',controls)
    print('Unregistered upper candidates:')
    for r in records:
        if r['status']!='exact-registration':
            print(hex(r['start']),r['bytes'],r['kind'],r['status'],r['evidence'])
    changes = [(hex(r['start']),r['status'],classify(r['start'],r['end'],live_before)[0])
               for r in records if r['status'] != classify(r['start'],r['end'],live_before)[0]]
    print('Live registry status changes since snapshot:',changes)
    if args.current:
        assert not changes
    if args.builds:
        for n in range(2):
            with tempfile.TemporaryDirectory(prefix='vaults-upper-census-') as tmp:
                print('Clean offline Rust 1.95.0 build/test',n+1,flush=True)
                subprocess.run(['cargo','+1.95.0','test','--offline','--locked',
                                '--manifest-path',str(ROOT/'src/vaults/Cargo.toml')],
                               env=dict(os.environ,CARGO_TARGET_DIR=tmp),check=True)
    assert registrations()==live_before
    print('PASS: snapshot re-derived; registry unchanged; no new compiled-byte credit or gate change')

if __name__=='__main__':
    main()
