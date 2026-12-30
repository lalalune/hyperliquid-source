#!/usr/bin/env python3
"""Register the windows of records.json in research/byte-windows/fp-action-wire.json (idempotent).

Run from the repository root after rebuild.py: python3 research/work-items/RE-001-node115-setbole-clone-rate-drop/register.py
"""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
SHARD = ROOT / 'research/byte-windows/fp-action-wire.json'
BASIS = ('Complete #115 .eh_frame FDE equals the Rust 1.95.0 ThinLTO function outside its relocation fields; '
         'exception tables and switch tables are equal and every operand resolves consistently')


def main():
    report = json.loads((HERE / 'records.json').read_text(encoding="utf-8"))
    shard = json.loads(SHARD.read_text(encoding="utf-8"))
    shard['windows'] = [w for w in shard['windows'] if not w.get('evidence', '').startswith(REL + '/')]
    for i, r in enumerate(report['records']):
        f = report['functions'][r['function']]
        assert f['kind'] == 'clone' and '7SetBole' in f['symbol'], f['symbol']
        shard['windows'].append(dict(
            id=f"node115-setbole-clone-rate-drop-{r['start']:x}",
            label=f"derived SetBole::clone (vote and outcome actions), unwind path calls drop_in_place::<RateCurve> ({r['start']:#x})",
            component='action-wire', target='node115', start=r['start'], end=r['end'],
            target_body_sha256=r['target_body_sha256'],
            source=dict(path=f'{REL}/bodies.bin', encoding='binary', offset=r['source_offset'], length=f['length'],
                        body_sha256=r['source_body_sha256']),
            source_kind='first-party clean-room rebuild', boundary_basis=BASIS,
            evidence=f'{REL}/records.json',
            relocations=dict(path=f'{REL}/records.json', pointer=['records', i, 'relocations'])))
    SHARD.write_text(json.dumps(shard, separators=(',', ':'), ensure_ascii=False) + '\n', encoding="utf-8")
    print('registered', len(report['records']), 'windows,', sum(r['end'] - r['start'] for r in report['records']), 'bytes')


if __name__ == '__main__':
    main()
