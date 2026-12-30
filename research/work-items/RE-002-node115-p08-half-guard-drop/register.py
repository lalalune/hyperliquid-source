"""Write the registry shard for the windows in records.json and pin the evidence digests.

  python3 -B research/work-items/RE-002-node115-p08-half-guard-drop/register.py          check only
  python3 -B research/work-items/RE-002-node115-p08-half-guard-drop/register.py --write  rewrite shard and digests
"""
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from packet_files import unchanged  # noqa: E402

ITEM = 'research/work-items/RE-002-node115-p08-half-guard-drop'
SHARD = 'research/byte-windows/rust-core-p08-half-guard-drop.json'
LABELS = {
    'drop_in_place': ('core (rustc 1.95.0 sysroot) core::ptr::drop_in_place::<core::array::Guard<Half>>, the unwind '
                      'cleanup of a two-element [Half; 2] array build (0x120-byte elements)'),
}
ROWS = {0x50eeea0: 'called from the 0x278-row map fold 0x4fcef30+0x23b with the initialised count 0 or 1',
        0x29e3a80: 'called from the 0x278-row map fold 0x294b130+0x23b with the initialised count 0 or 1',
        0x2778020: 'called from 0x276dfa3 and 0x276dfd2 (landing pads)',
        0x50ef0b0: 'called from 0x4fce478 and from the 0x288-row map fold 0x4fceb70+0x23b',
        0x29e5650: 'called from 0x294b8a8, 0x294bcab (0x288-row map fold 0x294ba70+0x23b) and 0x29ae8a9',
        0x3cf4c10: 'called from 0x3c0da4d'}
WIDE = ('core (rustc 1.95.0 sysroot) core::ptr::drop_in_place::<core::array::Guard<WideHalf>>, the unwind '
        'cleanup of a two-element [WideHalf; 2] array build (0x128-byte elements)')
BASIS = ('Complete .eh_frame FDE equals the Rust 1.95.0 ThinLTO function (codegen-units = 16) of the probe program '
         'outside its relocation fields; both operands resolve to the jemalloc sdallocx GOT slot')


def windows(root=Path('.')):
    report = json.loads((root/ITEM/'records.json').read_text(encoding="utf-8"))
    blob = (root/ITEM/'bodies.bin').read_bytes()
    out = []
    for i, r in enumerate(report['records']):
        f = report['functions'][r['function']]
        code = blob[f['source_offset']:f['source_offset']+f['length']]
        assert hashlib.sha256(code).hexdigest() == r['source_body_sha256']
        out.append({'id': 'node115-p08-half-guard-drop-%x' % r['start'], 'label': '%s [layout-equivalent stand-in element type; %s] (0x%x)' % (WIDE if 'WideHalf' in f['symbol'] else LABELS[f['kind']], ROWS[r['start']], r['start']),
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
