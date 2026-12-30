"""Register five distinct #115 placements of two risk cleanup bodies."""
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
records = json.loads(record.read_bytes())
if set(records) != {"0x1db5790", "0x1d927d0", "0x2a92e30", "0x2c81cd0", "0x2dd6f00"}:
    raise ValueError("placement set")
for addr, r in records.items():
    if not r["relocation_qualified"]:
        raise ValueError("unqualified body")
    size = r['end'] - r['start']
    if addr == '0x1db5790':
        body = 'research/work-items/RE-007-risk-spot-clearinghouse-drop/18a7e30.bin'
        role = 'core drop_in_place SpotClearinghouse'
    else:
        body = 'research/work-items/RE-007-risk-settled-outcome-drop/18796c0.bin'
        role = 'core drop_in_place SettledOutcomeHistory'
    dep = 'rust-core'
    pins[body] = hashlib.sha256(Path(body).read_bytes()).hexdigest()
    if pins[body] != r['source_body_sha256'] or addr != hex(r['start']):
        raise ValueError('record mismatch')
    key = 'node115-risk-spot-cleanup-placements-' + addr[2:]
    windows[key] = dict(id=key, component='risk', dependency=dep, target='node115',
        label=f'{role} ({addr})',
        start=r['start'], end=r['end'], target_body_sha256=r['target_body_sha256'],
        source_kind=role,
        boundary_basis='Complete node #115 .eh_frame FDE, Rust 1.95.0 ThinLTO, CFI rows checked',
        evidence=str(record), source=dict(path=body, encoding='binary', offset=0,
            length=size, body_sha256=pins[body]),
        relocations=dict(path=str(record), pointer=[addr, 'relocations']))
idx = json.loads(index.read_bytes())
if any(idx['evidence_sha256'].get(k) != val for k, val in pins.items() if k != str(record)):
    raise ValueError('unverified shared source')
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
