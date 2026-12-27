"""RE-001 #3906. Replay the seven vendored JSON placements and reject bad bindings."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-i3906-foundation-serde-placement'
REPLAY = runpy.run_path(str(PACKET / 'replay.py'))
SHARDS = ('rpc-error-entry', 'pretty-number-pairs', 'spot-slab-entry', 'update-class-entry', 'flat-log')


class SerdePlacement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs = REPLAY['inputs']()
        cls.blob = (PACKET / 'placed.bin').read_bytes()
        cls.cases = []
        for row in cls.inputs:
            a = row['start']
            raw = REPLAY['AUDIT']['load_source_bytes'](dict(row, size=row['end']-a))
            fields = REPLAY['AUDIT']['load_relocations'](row)
            cls.cases.append((a, raw, fields, row['target_body_sha256']))

    def test_complete_target_and_registry(self):
        self.assertEqual(REPLAY['compare'](self.inputs), self.blob)
        self.assertEqual(len(self.blob), 4376)
        entries = []
        for name in SHARDS:
            path = ROOT / 'research/byte-windows' / f'dep-{name}.json'
            entries.extend(json.loads(path.read_bytes())['windows'])
        self.assertEqual([r['prior_candidate'] for r in entries], self.inputs)
        offset = 0
        for row in entries:
            src = row['source']
            self.assertEqual(ROOT / src['path'], PACKET / 'placed.bin')
            self.assertEqual(src['offset'], offset)
            self.assertIsNone(row.get('relocations'))
            end = offset + row['end'] - row['start']
            self.assertEqual(src['length'], end-offset)
            self.assertEqual(sha256(self.blob[offset:end]).hexdigest(), row['target_body_sha256'])
            offset = end
        self.assertEqual(offset, len(self.blob))

    def test_each_destination_and_width(self):
        place = REPLAY['place']
        count = 0
        for a, raw, fields, expected in self.cases:
            for i in range(len(fields)):
                bad = deepcopy(fields)
                bad[i]['target_va'] ^= 1
                self.assertNotEqual(sha256(place(a, raw, bad)).hexdigest(), expected)
                bad[i]['width'] = 8
                with self.assertRaises(SystemExit):
                    place(a, raw, bad)
                count += 1
            with self.assertRaises(SystemExit):
                place(a, raw[:-1], fields)
            with self.assertRaises(SystemExit):
                place(a, raw, fields[:-1])
            with self.assertRaises(SystemExit):
                place(a, raw, [fields[0]] + fields[:-1])
        self.assertEqual(count, 108)

    def test_pair_writer_cannot_be_swapped(self):
        arrays = [item for item in self.cases if len(item[1]) == 749]
        self.assertEqual(len(arrays), 3)
        self.assertEqual(len({r[1] for r in arrays}), 1)
        for a, raw, fields, expected in arrays:
            for other, _, wrong, _ in arrays:
                if other == a:
                    continue
                edited = deepcopy(fields)
                writers = {f['offset']: f['target_va'] for f in wrong if f['offset'] in (216, 422)}
                self.assertEqual(len(writers), 2)
                for field in edited:
                    if field['offset'] in writers:
                        field['target_va'] = writers[field['offset']]
                placed = REPLAY['place'](a, raw, edited)
                self.assertNotEqual(sha256(placed).hexdigest(), expected)
