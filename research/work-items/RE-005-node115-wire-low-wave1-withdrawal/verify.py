"""Replay a scoped rule-(g) withdrawal; no target execution or byte credit."""
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location('wire_image', ROOT /
    'research/work-items/RE-005-node115-wire-low-modify/verify.py')
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)
BASE = 'research/work-items/RE-010-i3912-action-wire-relocations-wave1/'


def _strict_object_pairs_222_0134(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def check_row(node, row, blob):
    V.require(row['start'] < 0x43055b0, 'partition')
    target = node.body(row['start'])
    size = row['end'] - row['start']
    source = row['source']
    V.require(source['path'] == BASE + 'placed.bin', 'source provenance')
    body = blob[source['offset']:source['offset'] + size]
    V.require(len(body) == len(target) == size, 'FDE extent')
    V.require(V.digest(target) == row['target_body_sha256'], 'target digest')
    V.require(V.digest(body) == source['body_sha256'], 'placed digest')
    V.require(bool(row['placed_fields']), 'no placed operands')
    for field in row['placed_fields']:
        off = field['offset']
        V.require(field['kind'] in (2, 4, 9) and field['width'] == 4,
                  'placement field kind/width')
        V.require(0 <= off <= size - 4, 'field bounds')
        V.require(body[off:off+4] == target[off:off+4], 'placed operand mismatch')
    return len(row['placed_fields'])


def verify():
    record = json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_222_0134)
    V.require(record['target_sha256'] == V.SHA, 'artifact')
    node = V.Image(ROOT / 'artifacts/node/115/hl-node', True)
    blob = (ROOT / BASE / 'placed.bin').read_bytes()
    old = json.loads((ROOT / BASE / 'comparison.json').read_text())
    by_start = {r['start']: r for r in old['records']}
    active = json.loads((ROOT / 'research/byte-windows/fp-action-wire.json').read_text())['windows']
    ids = {w['id']: w for w in active}
    fields = 0
    for row in record['records']:
        fields += check_row(node, row, blob)
        previous = by_start[row['start']]
        V.require(previous['placed_reloc_count'] == len(row['placed_fields']), 'placement count')
        V.require(previous['source_offset'] == row['source']['offset'], 'archive offset')
        # A future clean rebuild may re-register the same id, but not this source.
        V.require(row['id'] not in ids or ids[row['id']]['source']['path'] != BASE + 'placed.bin',
                  'withdrawn placed source re-registered')
    V.require(len(record['records']) == record['withdrawn_windows'] == 74, 'count')
    V.require(sum(r['end']-r['start'] for r in record['records']) ==
              record['withdrawn_bytes'] == 100206, 'bytes')
    print(f'PASS #115 {V.SHA}: 74 withdrawn windows / 100206 bytes / {fields} placed fields')


if __name__ == '__main__':
    verify()
