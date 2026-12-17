"""Offline replay of the #115 indented-JSON writers of VoteGlobalAction."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-i3929-p12-vote-action-pretty-json'
spec = importlib.util.spec_from_file_location('vote_action_summary', PACKET / 'summary.py')
summary = importlib.util.module_from_spec(spec)
spec.loader.exec_module(summary)
packet = summary.packet
base = packet.base


class VoteActionPrettyJson(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = base.Image(base.NODE.read_bytes())
        cls.records = json.loads((PACKET / 'records.json').read_text())['records']
        cls.data = (PACKET / 'bodies.bin').read_bytes()
        shard = json.loads((ROOT / packet.SHARD).read_text())['windows']
        cls.windows = {w['start']: w for w in shard if w['source']['path'].startswith(packet.REL + '/')}

    def test_records_replay(self):
        self.assertEqual(base.measure(self.image, self.records, self.data)['functions'], len(self.records))

    def test_logged_totals(self):
        log = (PACKET / 'offline.log').read_text()
        self.assertIn(json.dumps(summary.totals(), indent=1), log)

    def test_changed_code_is_rejected(self):
        for record in [r for r in self.records if r['start'] in self.windows][::8]:
            free = set(range(record['end'] - record['start'])) - {
                f['offset'] + i for f in record['relocations'] for i in range(4)}
            data = bytearray(self.data)
            data[record['source_offset'] + max(free)] ^= 1
            changed = copy.deepcopy(record)
            size = record['end'] - record['start']
            changed['source_body_sha256'] = base.digest(
                bytes(data[record['source_offset']:record['source_offset'] + size]))
            with self.assertRaisesRegex(ValueError, 'differs'):
                base.measure(self.image, [changed], bytes(data))

    def test_other_variant_name_is_rejected(self):
        record = copy.deepcopy(next(r for r in self.records if r['start'] == 0x2832520))
        self.assertIn(['bytes', b'JJ'.hex()], record['refers'])
        record['refers'] = [['bytes', b'KK'.hex()] if w == ['bytes', b'JJ'.hex()] else w for w in record['refers']]
        with self.assertRaisesRegex(ValueError, 'refers to something else'):
            base.measure(self.image, [record], self.data)

    def test_labels_follow_target_callers(self):
        parents = packet.callers(self.image, self.windows)
        for start, window in self.windows.items():
            self.assertEqual(window['dependency'], 'vendored-crates')
            self.assertEqual(window['component'] == 'action-wire', bool(parents[start] & packet.VOTE_ACTION))


if __name__ == '__main__':
    unittest.main()
