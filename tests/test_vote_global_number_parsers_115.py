"""Offline replay of the three number parsers called by the #115 vote_global executors."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-010-i3912-vote-global-number-parsers'
spec = importlib.util.spec_from_file_location('vote_global_number_parsers', PACKET / 'verify.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class NumberParsers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = packet.Image(packet.NODE.read_bytes())
        cls.records = json.loads((PACKET / 'records.json').read_text())['records']
        cls.data = (PACKET / 'bodies.bin').read_bytes()

    def rejects(self, records, data, message):
        with self.assertRaisesRegex(ValueError, message):
            packet.measure(self.image, records, data)

    def test_replay(self):
        self.assertEqual(packet.measure(self.image, self.records, self.data),
                         dict(functions=6, bytes=2620, raw_equal=2484, relocations=34))

    def test_every_changed_byte_is_rejected(self):
        for record in self.records[::2]:
            masked = {f['offset'] + i for f in record['relocations'] for i in range(4)}
            for at in range(record['end'] - record['start']):
                body = bytearray(self.data[record['source_offset']:][:record['source_length']])
                body[at] ^= 1
                same = packet.compare(bytes(body), self.image.body(record['start']), record['relocations'])
                self.assertEqual(same['relocation_qualified'], at in masked)

    def test_every_destination_is_checked(self):
        for index, record in enumerate(self.records):
            for at in range(len(record['relocations'])):
                records = copy.deepcopy(self.records)
                field = records[index]['relocations'][at]
                field['symbol'] = 'to_f64' if field['symbol'] != 'to_f64' else 'parse_number'
                self.rejects(records, self.data, 'does not lead to')

    def test_bounds_and_source_are_checked(self):
        self.rejects([dict(self.records[0], end=self.records[0]['end'] - 1)], self.data, 'not a whole function')
        self.rejects(self.records, bytes([self.data[0] ^ 1]) + self.data[1:], 'source body')

    def test_only_the_three_executors_call_them(self):
        sites = packet.callers(self.image)
        self.assertEqual(len(sites), 18)
        for executor in packet.EXECUTORS:
            end = self.image.ends[executor]
            self.assertEqual(sum(executor <= site < end for site, _ in sites), 6)

    def test_windows_come_from_the_records(self):
        shard = json.loads(packet.SHARD.read_text())['windows']
        prefix = packet.REL + '/'
        mine = {}
        for w in shard:
            cur = w
            while cur and not cur['source']['path'].startswith(prefix):
                cur = cur.get('prior_candidate')
            if cur:
                self.assertEqual((w['start'], w['end'], w['target_body_sha256']),
                                 (cur['start'], cur['end'], cur['target_body_sha256']))
                mine[cur['start']] = cur
        self.assertEqual(set(mine), {r['start'] for r in self.records})
        for record in self.records:
            window = mine[record['start']]
            self.assertEqual(window['end'], record['end'])
            self.assertEqual(window['source']['body_sha256'], record['source_body_sha256'])


if __name__ == '__main__':
    unittest.main()
