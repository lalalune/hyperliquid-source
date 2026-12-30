"""Register the #115 ReferenceOracle MessagePack reader and shared cleanup."""
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, 'tools')
from vaults_registry_i3925 import upsert_windows

here = Path(__file__).resolve().parent.relative_to(Path.cwd())
shard = Path('research/byte-windows/fp-risk.json')
index = Path('research/byte-windows.json')
record = here / 'records.json'
pins = {str(record): hashlib.sha256(record.read_bytes()).hexdigest()}
windows = {}
for addr, r in json.loads(record.read_bytes()).items():
    if not r["relocation_qualified"]:
        raise ValueError("wrong reader")
    size = r['end'] - r['start']
    body, dep, role = {
        '0x1b258c0': (str(here / 'decoder.bin'), 'vendored-crates',
                      'rmp-serde 1.3.0 any_inner ReferenceOracle visitor'),
        '0x18a7b40': ('research/work-items/RE-007-risk-reference-oracle-json-drop/drop.bin',
                      'rust-core', 'core drop_in_place ReferenceOracle (shared JSON body)'),
    }[addr]
    pins[body] = hashlib.sha256(Path(body).read_bytes()).hexdigest()
    if pins[body] != r['source_body_sha256'] or addr != hex(r['start']):
        raise ValueError('record mismatch')
    key = 'node115-risk-reference-oracle-messagepack-' + addr[2:]
    windows[key] = dict(id=key, component='risk', dependency=dep, target='node115',
        label=f'{role} ({addr})',
        start=r['start'], end=r['end'], target_body_sha256=r['target_body_sha256'],
        source_kind=role,
        boundary_basis='Complete node #115 .eh_frame FDE, Rust 1.95.0 ThinLTO, CFI rows checked',
        evidence=str(record), source=dict(path=body, encoding='binary', offset=0,
            length=size, body_sha256=pins[body]),
        relocations=dict(path=str(record), pointer=[addr, 'relocations']))
idx = json.loads(index.read_bytes())
seen = set()
for path in [index, *map(Path, idx['shards'])]:
    for w in json.loads(path.read_bytes())['windows']:
        key = w['id']
        if key in windows:
            if path != shard or w != windows[key] or key in seen:
                raise ValueError('changed registration ' + key)
            seen.add(key)
        elif w['target'] == 'node115' and any(w['start'] < row['end'] and row['start'] < w['end']
                                              for row in windows.values()):
            raise ValueError('overlap ' + key)
if seen:
    if seen != windows.keys() or not pins.items() <= idx['evidence_sha256'].items():
        raise ValueError('partial registration or changed evidence')
else:
    pretty = [p for p in (index, shard) if p.read_text(encoding="utf-8").startswith('{\n')]
    print('replaced, added', upsert_windows(list(windows.values()), shard=str(shard), evidence=pins))
    for path in pretty:
        path.write_text(json.dumps(json.loads(path.read_bytes()), indent=2) + '\n', encoding="utf-8")
