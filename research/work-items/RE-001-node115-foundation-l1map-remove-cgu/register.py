#!/usr/bin/env python3
"""Register the windows of records.json in research/byte-windows/foundation-l1map-remove-cgu.json.

The shard is rewritten from records.json, added to the index shard list once, and the packet evidence
(records.json, bodies.bin) is pinned in evidence_sha256. Other rows and shards are not touched.
"""
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SHARD = 'research/byte-windows/foundation-l1map-remove-cgu.json'
REL = HERE.relative_to(ROOT).as_posix()

# start -> (id suffix, label, component, dependency)
ROWS = {
    a: (f'{a:x}', 'foundation L1Map::remove, 56-byte row whose value is an L1Map with 112-byte rows; calls '
                  f'BTreeMap::remove out of line [stand-in types] (0x{a:x})', 'foundation', None)
    for a in (0x4dddf70, 0x4ddf7e0, 0x4ddfdc0)
}


def sha(path):
    return hashlib.sha256((ROOT/path).read_bytes()).hexdigest()


def main():
    report = json.loads((HERE/'records.json').read_text(encoding="utf-8"))
    if sorted(r['start'] for r in report['records']) != sorted(ROWS):
        raise ValueError('records.json and ROWS disagree')
    windows = []
    for i, r in enumerate(report['records']):
        suffix, label, component, dependency = ROWS[r['start']]
        f = report['functions'][r['function']]
        row = dict(id='node115-l1map-remove-cgu-'+suffix, label=label, component=component)
        if dependency:
            row['dependency'] = dependency
        row.update(target='node115', start=r['start'], end=r['end'], target_body_sha256=r['target_body_sha256'],
                   source=dict(path=REL+'/bodies.bin', encoding='binary', offset=f['source_offset'],
                               length=f['length'], body_sha256=r['source_body_sha256']),
                   source_kind='first-party clean-room rebuild',
                   boundary_basis='Complete #115 .eh_frame FDE equals the Rust 1.95.0 ThinLTO function outside its '
                                  'relocation fields; exception tables and referenced constants are equal and every '
                                  'operand resolves consistently',
                   evidence=REL+'/records.json',
                   relocations=dict(path=REL+'/records.json', pointer=['records', i, 'relocations']))
        windows.append(row)
    (ROOT/SHARD).write_text(json.dumps(dict(schema_version=1, windows=windows), separators=(',', ':'))+'\n', encoding="utf-8")
    index_path = ROOT/'research/byte-windows.json'
    index = json.loads(index_path.read_text(encoding="utf-8"))
    if SHARD not in index['shards']:
        index['shards'].append(SHARD)
    for name in ('records.json', 'bodies.bin'):
        index['evidence_sha256'][REL+'/'+name] = sha(REL+'/'+name)
    index_path.write_text(json.dumps(index, separators=(',', ':'), ensure_ascii=False)+'\n', encoding="utf-8")
    print(len(windows), 'windows', sum(w['end']-w['start'] for w in windows), 'bytes')


if __name__ == '__main__':
    main()
