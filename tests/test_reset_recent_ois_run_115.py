"""Offline replay of the timed bucket runner reset_recent_ois of node #115 (0x4229fe0)."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-reset-recent-ois-run'
spec = importlib.util.spec_from_file_location('reset_recent_ois_run', PACKET / 'verify.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class ResetRecentOisRun(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = packet.Image(packet.NODE.read_bytes())
        cls.records = json.loads((PACKET / 'records.json').read_text())['records']
        cls.data = (PACKET / 'bodies.bin').read_bytes()

    def rejects(self, records, data, message):
        with self.assertRaisesRegex(ValueError, message):
            packet.measure(self.image, records, data)

    def test_replay(self):
        result = packet.measure(self.image, self.records, self.data)
        self.assertEqual((result['functions'], result['bytes'], result['relocations'], result['constants']),
                         (1, 1608, 41, 6))

    def test_every_changed_byte_is_rejected(self):
        record = self.records[0]
        masked = {f['offset'] + i for f in record['relocations'] for i in range(4)}
        for at in range(record['end'] - record['start']):
            body = bytearray(self.data)
            body[at] ^= 1
            same = packet.compare(bytes(body), self.image.body(record['start']), record['relocations'])
            self.assertEqual(same['relocation_qualified'], at in masked)

    def test_every_destination_is_checked(self):
        for at, field in enumerate(self.records[0]['relocations']):
            records = copy.deepcopy(self.records)
            changed = records[0]['relocations'][at]
            if field['symbol'] == packet.CONSTANT:
                changed['constant'] = ('ff' if field['constant'][:2] != 'ff' else '00') + field['constant'][2:]
                self.rejects(records, self.data, 'constant differs')
            else:
                changed['symbol'] = 'record' if field['symbol'] != 'record' else 'MAP'
                self.rejects(records, self.data, 'does not lead to')

    def test_bounds_and_source_are_checked(self):
        self.rejects([dict(self.records[0], end=self.records[0]['end'] - 1)], self.data, 'not a whole function')
        self.rejects(self.records, bytes([self.data[0] ^ 1]) + self.data[1:], 'source body')

    def test_three_callers_pass_the_guard_name(self):
        self.assertEqual(sorted(packet.callers(self.image)), sorted(packet.CALLS))
        self.assertEqual(packet.name_loads(self.image), [True, True, True])

    def test_data_objects(self):
        found = packet.data_objects(self.image)
        self.assertEqual(found['record Location'], ('base/src/bucket_guard.rs', 118, 21))
        self.assertTrue(found['LazyLock Location'][0].endswith('library/std/src/sync/once.rs'))

    def test_window_comes_from_the_record(self):
        shard = json.loads(packet.SHARD.read_text())['windows']
        mine = {w['start']: (w.get('prior_candidate') or w) for w in shard if (w.get('prior_candidate') or w)['source']['path'].startswith(packet.REL + '/')}
        self.assertEqual(set(mine), {r['start'] for r in self.records})
        for record in self.records:
            self.assertEqual(mine[record['start']]['end'], record['end'])
            self.assertEqual(mine[record['start']]['source']['body_sha256'], record['source_body_sha256'])
            self.assertEqual(mine[record['start']]['component'], 'foundation')


if __name__ == '__main__':
    unittest.main()
