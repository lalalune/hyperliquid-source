"""Check original #3914 windows and the eight exact Wave 1 promotions."""
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from packet_files import as_registered  # noqa: E402

WAVE = 'research/work-items/RE-010-i3914-l1-shared-relocations-wave1'
# Indices in Wave 1 comparison.json. Index 5 is a separate nonce-check packet.
PLACED = {0x38d2b00: 0, 0x38d2ef0: 1, 0x38d3100: 2, 0x38d7f20: 3,
          0x421e9d0: 4, 0x43099f0: 6, 0x4e36af0: 7, 0x5b07c50: 8}


def _validate_records(records):
    """Gate record windows to exact qword VAs before any lookup or file access.

    ``start`` keys both ``PLACED`` and the returned ``originals`` dict, and
    ``start``/``end``/``source_offset`` drive slicing in ``bind``.  Without
    an exact-type gate a float VA (``float(0x38d2b00)`` hashes and compares
    equal to the int key), a ``bool``, or an int subclass aliases a real
    window, a negative/oversized value escapes the native qword range, and
    a duplicate ``start`` silently overwrites an earlier original.  ``id``
    keys the registry lookup in ``original_rows`` the same way, so it gets
    the same exact-type and duplicate gate instead of crashing there with
    ``KeyError``/``TypeError`` or collapsing in the ``ids`` set.
    """
    if type(records) is not list:
        raise ValueError('records must be an exact list')
    seen = set()
    seen_ids = set()
    for record in records:
        if type(record) is not dict:
            raise ValueError('record must be an exact dict')
        if any(type(k) is not str for k in record) or not {'id', 'start', 'end', 'source_offset'} <= set(record):
            raise ValueError('record must have exact-str id/start/end/source_offset keys')
        if type(record['id']) is not str or not record['id']:
            raise ValueError('id must be a non-empty exact str')
        if record['id'] in seen_ids:
            raise ValueError('duplicate record id')
        seen_ids.add(record['id'])
        for key in ('start', 'end', 'source_offset'):
            value = record[key]
            if type(value) is not int:
                raise ValueError(f'{key} must be an exact int')
        if not 0 <= record['start'] < record['end'] <= 1 << 64:
            raise ValueError('window must satisfy 0 <= start < end <= 2**64')
        if record['source_offset'] < 0:
            raise ValueError('source_offset must be non-negative')
        if record['start'] in seen:
            raise ValueError('duplicate record start')
        seen.add(record['start'])


def original_rows(case, root, base, records, registry):
    """Return the original owners only after validating their live registrations."""
    _validate_records(records)
    evidence = f'{base}/records.json'
    starts = {r['start'] for r in records}
    ids = {r['id'] for r in records}
    active = [w for w in registry['windows']
              if w['start'] in starts or w['id'] in ids or w['evidence'] == evidence
              or w.get('prior_candidate', {}).get('evidence') == evidence]
    case.assertCountEqual([w['start'] for w in active], starts)
    case.assertCountEqual([w['id'] for w in active], ids)
    # A later wave may own a row now. Step back to Wave 1 where it placed the row, else to this packet.
    by_start = {w['start']: as_registered([w], (WAVE if w['start'] in PLACED else base).rsplit('/', 1)[1])[0]
                for w in active}

    def pinned(path):
        data = (root / path).read_bytes()
        case.assertEqual(hashlib.sha256(data).hexdigest(), registry['evidence_sha256'][path])
        return data

    def bind(row, record, path, blob, index):
        case.assertEqual((row['target'], row['component']), ('node115', 'l1-shared'))
        for key in ('id', 'start', 'end', 'target_body_sha256'):
            case.assertEqual(row[key], record[key])
        case.assertEqual(row['evidence'], path)
        case.assertEqual(row['relocations'], {'path': path, 'pointer': ['records', index, 'relocations']})
        start, length = record['source_offset'], record['end'] - record['start']
        body = pinned(blob)[start:start + length]
        case.assertEqual(len(body), length)
        case.assertEqual(hashlib.sha256(body).hexdigest(), record['source_body_sha256'])
        case.assertEqual(row['source'], {'encoding': 'binary', 'path': blob, 'offset': start,
                                         'length': length, 'body_sha256': record['source_body_sha256']})

    case.assertEqual(json.loads(pinned(evidence))['records'], records)
    wave = f'{WAVE}/comparison.json'
    placement = json.loads(pinned(wave))
    case.assertEqual(placement['target_sha256'], registry['targets']['node115']['sha256'])
    placed = placement['records']
    originals = {}
    for index, record in enumerate(records):
        start = record['start']
        row = by_start[start]
        if start in PLACED:
            j = PLACED[start]
            bind(row, placed[j], wave, f'{WAVE}/placed.bin', j)
            case.assertEqual(row['target_body_sha256'], record['target_body_sha256'])
            case.assertIn('prior_candidate', row)
            row = row['prior_candidate']
        bind(row, record, evidence, f'{base}/bodies.bin', index)
        originals[start] = row
    return originals
