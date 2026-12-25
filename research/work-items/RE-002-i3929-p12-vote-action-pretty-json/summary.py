"""Totals of the windows this packet registers, recomputed from the shard, the bodies and the target."""
import collections
import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('vote_action_pretty_json', HERE / 'rebuild.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)
sys.path.insert(0, str(packet.ROOT / 'tools'))
from packet_files import as_registered  # noqa: E402


def totals():
    image = packet.base.Image(packet.base.NODE.read_bytes())
    records = {r['start']: r for r in json.loads((HERE / 'records.json').read_text())['records']}
    data, count = (HERE / 'bodies.bin').read_bytes(), collections.Counter()
    for w in as_registered(json.loads((packet.ROOT / packet.SHARD).read_text())['windows'], HERE.name):
        if not w['source']['path'].startswith(packet.REL + '/'):
            continue
        record, size = records[w['start']], w['end'] - w['start']
        body = data[record['source_offset']:record['source_offset'] + size]
        raw = sum(a == b for a, b in zip(body, image.body(w['start'])))
        count['windows'] += 1
        count['bytes'] += size
        count['raw_equal_bytes'] += raw
        count['relocation_field_bytes'] += 4 * len(record['relocations'])
        count['bytes ' + w['component']] += size
        count['windows ' + w['component']] += 1
        count['windows with every byte raw-equal'] += raw == size
    count['distinct compiled bodies'] = len({records[w]['source_offset'] for w in records if any(
        w == x['start'] for x in json.loads((packet.ROOT / packet.SHARD).read_text())['windows'])})
    return dict(count)


if __name__ == '__main__':
    print(json.dumps(totals(), indent=1))
