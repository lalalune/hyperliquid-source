"""Emit just the selected shard through the repository census registrar, preserving all other allocations."""
import json
import tempfile
import sys
from pathlib import Path

from inventory import HERE, ROOT, check, own, sha
from byte_progress import load_registry
from byte_windows_io import replace_windows
import register_census_delta as census

record_index = 0
if sys.argv[1:] == ['--outcome']:
    PACKET = HERE / 'arguments'
    component = 'action-wire'
    ID = 'node115-action-wire-outcome-error-41cad80'
    extent = (0x41cad80, 0x41cae8d)
    label = 'Outcome error formatter via action tag 403 (0x41cad80)'
    record_index = 1
elif sys.argv[1:] == ['--order']:
    PACKET = HERE / 'order'
    component = 'action-wire'
    ID = 'node115-action-wire-order-error-41c9b70'
    extent = (0x41c9b70, 0x41c9f5b)
    label = 'Order error formatter via action tags 61, 200, 392 (0x41c9b70)'
elif sys.argv[1:] == ['--tif']:
    PACKET = HERE / 'tif'
    component = 'orderbook'
    ID = 'node115-orderbook-tif-debug-51ad190'
    extent = (0x51ad190, 0x51ad1bf)
    label = 'BookOrder Tif reference Debug via Option (0x51ad190)'
elif len(sys.argv) == 1:
    PACKET = HERE
    component = 'fees'
    ID = 'node115-fees-rmp-fee-rate-map-36a5440'
    extent = (0x36a5440, 0x36a54a0)
    label = 'FeeRateMap::deserialize via FeeRateMapSerde (RMP, 0x36a5440)'
else:
    raise SystemExit('usage: register.py [--tif|--order|--outcome]')
SHARD = f'research/byte-windows/fp-{component}.json'


def main():
    registry = load_registry(ROOT)
    check(SHARD in json.loads((ROOT / 'research/byte-windows.json').read_text(encoding="utf-8"))['shards'], SHARD)
    evidence = (PACKET / ('outcome.json' if record_index else 'comparison.json')).relative_to(ROOT).as_posix()
    excerpt = ((HERE / 'order/outcome.bin') if record_index else PACKET / 'wrapper.bin').relative_to(ROOT).as_posix()
    doc = json.loads((ROOT / evidence).read_bytes())
    r = doc['records'][record_index]
    a, b = r['start'], r['end']
    source = (ROOT / excerpt).read_bytes()
    check(doc['sha256'] == own.SHA and (a, b) == extent
          and source.hex() == r['source_hex'] and r['relocation_qualified'], 'rebuild')
    row = dict(id=ID, target='node115', component=component, start=a, end=b,
               label=label,
               target_body_sha256=sha(bytes.fromhex(r['target_hex'])),
               source=dict(path=excerpt, encoding='binary', offset=0,
                           length=len(source), body_sha256=sha(source)),
               source_kind='first-party clean-room rebuild',
               boundary_basis='Complete #115 .eh_frame FDE and rustc 1.95.0 ThinLTO STT_FUNC',
               evidence=evidence, relocations=dict(path=evidence, pointer=['records', record_index, 'relocations']))
    extra = {}
    if component == 'action-wire':
        path = (HERE / 'order/registry.json').relative_to(ROOT).as_posix()
        index = json.loads((ROOT / path).read_bytes())
        check(index['sha256'] == own.SHA and index['records'][record_index] ==
              dict(start=a, end=b, source_offset=0, source_body_sha256=sha(source),
                   relocations=r['relocations']), 'registration references')
        row['relocations']['path'] = path
        extra[path] = sha((ROOT / path).read_bytes())
    existing = json.loads((ROOT / SHARD).read_bytes())['windows']
    for w in registry['windows']:
        if w['id'] == ID:
            check(w == row and w in existing, 'conflicting registration')
            return
        check(w['target'] != 'node115' or b <= w['start'] or a >= w['end'], w['id'])
    # The fees shard also contains a dependency row. Treat its existing rows as
    # the registrar's inline list to keep every prior allocation in place.
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        base = Path(tmp)
        (base / 'research').mkdir()
        index = base / 'research/byte-windows.json'
        index.write_text(json.dumps(dict(schema_version=1, windows=existing, evidence_sha256={})), encoding="utf-8")
        packet = base / 'delta'
        packet.mkdir()
        (packet / 'census.json').write_text(json.dumps(dict(records=[row])), encoding="utf-8")
        (packet / 'bodies.bin').write_bytes(source)
        (packet / 'census.py').write_text(
            f"WINDOW_PREFIX = {ID!r}\n"
            "def build_delta(records, bodies_sha, census_sha):\n"
            "    return dict(windows=records, evidence_sha256={})\n", encoding="utf-8")
        census.ROOT = base
        census.register(packet)
        result = json.loads(index.read_bytes())
        check(result['windows'] == existing + [row], 'unexpected delta')
        del result['evidence_sha256']
        pretty = (ROOT / SHARD).read_text(encoding="utf-8").startswith('{\n')
        style = {'indent': 2} if pretty else {'separators': (',', ':')}
        (ROOT / SHARD).write_text(json.dumps(result, **style) + '\n', encoding="utf-8")
    pins = registry['evidence_sha256']
    pins.update(extra)
    pins.update({path: sha((ROOT / path).read_bytes()) for path in (excerpt, evidence)})
    replace_windows(ROOT, {}, pins)


if __name__ == '__main__':
    main()
