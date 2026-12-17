"""Offline replay of the #115 `Action` serializer matches."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-010-alt-action-serializers'
spec = importlib.util.spec_from_file_location('alt_action_serializers', PACKET / 'rebuild.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class ActionSerializers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = packet.Image(packet.NODE.read_bytes())
        cls.records = json.loads((PACKET / 'comparison.json').read_text())['records']
        cls.data = (PACKET / 'bodies.bin').read_bytes()

    def rejects(self, records, data, message):
        with self.assertRaisesRegex(ValueError, message):
            packet.measure(self.image, records, data)

    def record(self, test):
        return copy.deepcopy(next(r for r in self.records if test(r)))

    def test_every_record_replays(self):
        total = packet.measure(self.image, self.records, self.data)
        self.assertEqual(total['functions'], len(self.records))
        self.assertGreater(total['checked_operands'], 1000)

    def test_changed_code_and_bounds_are_rejected(self):
        for record in self.records[::25]:
            at = record['source_offset']
            changed = self.data[:at] + bytes([self.data[at] ^ 1]) + self.data[at + 1:]
            self.rejects([record], changed, 'source body')
            forged = dict(record, source_body_sha256=packet.digest(changed[at:at + record['end'] - record['start']]))
            self.rejects([forged], changed, 'differs')
            self.rejects([dict(record, end=record['end'] - 1)], self.data, 'not a whole function')

    def test_other_literal_or_jump_table_is_rejected(self):
        for kind in ('bytes', 'table'):
            record = self.record(lambda r: any(w[0] == kind for w in r['refers']))
            what = next(w for w in record['refers'] if w[0] == kind)
            what[1] = '78' + what[1][2:] if kind == 'bytes' else what[1][::-1]
            self.rejects([record], self.data, 'refers to something else')

    def test_same_code_with_other_keys_is_not_matched(self):
        # These four functions equal the source of `Cancel {a, o}` outside relocations but
        # write other keys, so a comparison that ignores operands would accept them as `Cancel`.
        cancel = [r for r in self.records if '..types..Cancel$GT$' in r['symbol']]
        starts = {r['start'] for r in cancel}
        for start in (0x53af860, 0x518f830, 0x28e6ed0, 0x23ff8e0):
            record = next(dict(r) for r in cancel if r['end'] - r['start'] == 573)
            self.assertNotIn(start, starts)
            fields = list(zip(record['relocations'], record['refers']))
            body = self.data[record['source_offset']:record['source_offset'] + 573]
            self.assertTrue(packet.compare(body, self.image.body(start), record['relocations'])['relocation_qualified'])
            self.assertIn(False, [packet.refers(self.image, start, f['offset'], w) for f, w in fields])

    def test_library_generic_needs_enough_code(self):
        record = self.record(lambda r: r['basis'] == 'code')
        fields = list(zip(record['relocations'], record['refers']))
        self.assertIsNone(packet.evidence(record['symbol'], 4 * len(fields) + 127, fields))
        self.assertIsNone(packet.evidence(packet.CRATE, 10_000, fields))

    def test_registered_windows_come_from_records(self):
        shard = json.loads(packet.SHARD.read_text())['windows']
        mine = [w for w in shard if w['source']['path'].startswith(packet.REL + '/')]
        want = {r['start']: packet.window(i, r, self.image) for i, r in enumerate(self.records)}
        self.assertGreater(len(mine), 0)
        for window in mine:
            self.assertEqual(window, want[window['start']])


if __name__ == '__main__':
    unittest.main()
