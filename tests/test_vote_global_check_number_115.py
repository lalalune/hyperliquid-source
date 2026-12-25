"""Offline replay of check_number (0x41d5960), the text check of the #115 vote_global number parsers."""
import copy
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from replaced_rows import unfilled  # noqa: E402
PACKET = ROOT / 'research/work-items/RE-010-node115-vote-global-check-number'
spec = importlib.util.spec_from_file_location('vote_global_check_number', PACKET / 'verify.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class CheckNumber(unittest.TestCase):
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
                         dict(functions=1, bytes=501, raw_equal=487, relocations=4))

    def test_every_changed_byte_is_rejected(self):
        for record in self.records:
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
                field['symbol'] = 'to_f64' if field['symbol'] != 'to_f64' else 'parse_decimal'
                self.rejects(records, self.data, 'does not lead to')

    def test_bounds_and_source_are_checked(self):
        self.rejects([dict(self.records[0], end=self.records[0]['end'] - 1)], self.data, 'not a whole function')
        self.rejects(self.records, bytes([self.data[0] ^ 1]) + self.data[1:], 'source body')

    def test_only_the_four_vote_global_parsers_use_it(self):
        sites = packet.callers(self.image)
        self.assertEqual(len(sites), 4)
        self.assertEqual({kind for _, kind in sites}, {'slot'})
        for user in packet.USERS:
            self.assertEqual(sum(user <= site < self.image.ends[user] for site, _ in sites), 1)

    def test_windows_come_from_the_records(self):
        shard = json.loads(packet.SHARD.read_text())['windows']
        starts = {r['start'] for r in self.records}
        rows = [unfilled(w) for w in shard if w['start'] in starts]
        mine = {w['start']: w for w in rows if w['source']['path'].startswith(packet.REL + '/')}
        self.assertEqual(set(mine), {r['start'] for r in self.records})
        for record in self.records:
            window = mine[record['start']]
            self.assertEqual(window['end'], record['end'])
            self.assertEqual(window['source']['body_sha256'], record['source_body_sha256'])


if __name__ == '__main__':
    unittest.main()
