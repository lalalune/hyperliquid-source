"""Check each rule and every placed operand of the record and line writers."""
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/'research/work-items/RE-001-node115-alt-line-writer-placements'
sys.path.insert(0, str(ROOT/'tools'))
from byte_progress import load_registry  # noqa: E402
spec = importlib.util.spec_from_file_location('line_writer_placements', PACKET/'rebuild.py')
placer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(placer)


class LineWriterPlacements(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((PACKET/'records.json').read_bytes())
        cls.code = (PACKET/'linked-code.bin').read_bytes()
        cls.target = placer.Target()
        cls.rows, cls.shapes = placer.load()

    def test_replay_reproduces_the_packet(self):
        report, code = placer.run()
        self.assertEqual(report, self.report)
        self.assertEqual(code, self.code)
        self.assertEqual(report['totals'], dict(
            windows=81, bytes=35260, raw_before=31935, raw_after=34970, raw_equal=2,
            placed=797, open=90, second_copy_rejected=78))

    def test_placed_fields_decode_to_the_target_operands(self):
        at = placed = 0
        for r in self.report['records']:
            body = self.target.body(r['start'])
            code = self.code[at:at+len(body)]
            self.assertEqual((r['source_offset'], sha256(code).hexdigest()), (at, r['source_body_sha256']))
            masked = {i for x in r['relocations'] for i in range(x['offset'], x['offset']+4)}
            self.assertTrue(all(a == b for i, (a, b) in enumerate(zip(code, body, strict=True)) if i not in masked))
            self.assertTrue(all(code[i] == 0 for i in masked))
            for p in r['placements']:
                value, = struct.unpack_from('<i', body, p['offset'])
                self.assertEqual(r['start']+p['offset']+4+value, p['destination'])
                placed += 1
            at += len(body)
        self.assertEqual((at, placed), (len(self.code), 797))

    def test_identities_have_their_own_matched_window(self):
        starts = {w['start'] for w in load_registry(ROOT)['windows'] if w['target'] == 'node115'}
        writers = {r['start'] for r in self.rows}
        for address, packet in [*placer.IDENTITY.values(), placer.BASE_ERROR]:
            self.assertIn(address, starts)
            self.assertNotIn(address, writers)
            self.assertTrue((ROOT/'research/work-items'/packet).is_dir())

    def test_a_single_writer_supplies_no_held_out_address(self):
        row = next(r for r in self.rows if r['function'] == 'counted')
        alone, = placer.predict([row], self.shapes, self.target)
        self.assertNotIn('held-out', {k for k, _ in alone.values()})
        self.assertIn('identity', {k for k, _ in alone.values()})

    def test_record_specific_calls_stay_open(self):
        for r in self.report['records']:
            names = {x['symbol'] for x in r['relocations']}
            if r['function'] == 'write':
                self.assertEqual(names, {'_ZN4base7records3put'})
            elif r['function'] == 'put':
                self.assertTrue(len(names) == 1 and next(iter(names)).endswith('9serialize'))


if __name__ == '__main__':
    unittest.main()
