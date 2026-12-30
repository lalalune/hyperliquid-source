"""Write the registry shard for the windows in records.json and pin the evidence digests.

  python3 -B research/work-items/RE-002-node115-p08-ipnsort-b8/register.py          check only
  python3 -B research/work-items/RE-002-node115-p08-ipnsort-b8/register.py --write  rewrite shard and digests
"""
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from packet_files import unchanged  # noqa: E402

ITEM = 'research/work-items/RE-002-node115-p08-ipnsort-b8'
SHARD = 'research/byte-windows/dep-rust-core-p08-ipnsort-b8.json'
LABELS = {
    'ipnsort': ('core (rustc 1.95.0 sysroot) core::slice::sort::unstable::ipnsort, the slice::sort_unstable_by entry '
                'for more than 20 rows'),
}
ROWS = {0x5bd0a80: '0xb8-byte row ordered by the [u8; 32] at offset 0; tail-calls quicksort 0x5bd1040'}
BASIS = ('Complete .eh_frame FDE equals the Rust 1.95.0 ThinLTO function (codegen-units = 3) of the probe program '
         'outside its relocation fields; every operand resolves consistently (memcmp GOT slot, quicksort 0x5bd1040)')


def windows(root=Path('.')):
    report = json.loads((root/ITEM/'records.json').read_text(encoding="utf-8"))
    blob = (root/ITEM/'bodies.bin').read_bytes()
    out = []
    for i, r in enumerate(report['records']):
        f = report['functions'][r['function']]
        code = blob[f['source_offset']:f['source_offset']+f['length']]
        assert hashlib.sha256(code).hexdigest() == r['source_body_sha256']
        out.append({'id': 'node115-p08-sort-%s-%x' % (f['kind'].replace('_', '-'), r['start']), 'label': '%s [stand-in row types: %s] (0x%x)' % (LABELS[f['kind']], ROWS[r['start']], r['start']),
                    'component': 'foundation', 'dependency': 'rust-core', 'target': 'node115',
                    'start': r['start'], 'end': r['end'], 'target_body_sha256': r['target_body_sha256'],
                    'source': {'path': ITEM+'/bodies.bin', 'encoding': 'binary', 'offset': f['source_offset'],
                               'length': f['length'], 'body_sha256': r['source_body_sha256']},
                    'source_kind': 'sysroot-crate rebuild', 'boundary_basis': BASIS,
                    'evidence': ITEM+'/records.json',
                    'relocations': {'path': ITEM+'/records.json', 'pointer': ['records', i, 'relocations']}})
    return out


def foreign():
    """Rows other packets keep in this shard."""
    rows = json.loads(Path(SHARD).read_text(encoding="utf-8"))['windows'] if Path(SHARD).exists() else []
    return [w for w in rows if not w['evidence'].startswith(ITEM+'/') and not w['source']['path'].startswith(ITEM+'/')]


def main():
    shard = json.dumps({'schema_version': 1, 'windows': windows()+foreign()}, separators=(',', ':'), ensure_ascii=False)+'\n'
    digests = {ITEM+'/records.json': hashlib.sha256(Path(ITEM, 'records.json').read_bytes()).hexdigest(),
               ITEM+'/bodies.bin': hashlib.sha256(Path(ITEM, 'bodies.bin').read_bytes()).hexdigest()}
    if '--write' in sys.argv:
        Path(SHARD).write_text(shard, encoding="utf-8")
        text = Path('research/byte-windows.json').read_text(encoding="utf-8")
        reg = json.loads(text)
        if SHARD not in reg['shards']:
            reg['shards'].append(SHARD)
        reg['evidence_sha256'].update(digests)
        style = {'indent': 2} if text.startswith('{\n') else {'separators': (',', ':')}
        Path('research/byte-windows.json').write_text(json.dumps(reg, ensure_ascii=False, **style)+'\n', encoding="utf-8")
    reg = json.loads(Path('research/byte-windows.json').read_text(encoding="utf-8"))
    assert unchanged(SHARD, shard.encode()), 'shard is stale'
    assert SHARD in reg['shards'] and all(reg['evidence_sha256'].get(k) == v for k, v in digests.items())
    print('windows', len(windows()), 'shard ok')


if __name__ == '__main__':
    main()
