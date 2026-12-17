"""Check the unit table, the held-out constants and every placed helper operand of the lock scopes."""
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/'research/work-items/RE-001-node115-alt-lock-local-placements'
spec = importlib.util.spec_from_file_location('lock_local_placements', PACKET/'rebuild.py')
placer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(placer)


class LockLocalPlacements(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((PACKET/'records.json').read_bytes())
        cls.code = (PACKET/'linked-code.bin').read_bytes()
        cls.target = placer.Target()
        cls.table = placer.units(cls.target)
        cls.rows = sorted(placer.scopes(), key=lambda r: r['start'])

    def test_replay_reproduces_the_packet(self):
        report, code = placer.run()
        self.assertEqual(report, self.report)
        self.assertEqual(code, self.code)
        self.assertEqual(report['totals'], dict(
            other_unit_rejected=910, bytes=157427, raw_before=153386, raw_after=156942, placed=994, open=155))

    def test_placed_fields_decode_to_the_target_operands(self):
        at = placed = 0
        for r in self.report['records']:
            body = self.target.body(r['start'])
            code = self.code[at:at+len(body)]
            self.assertEqual(r['source_offset'], at)
            self.assertEqual(sha256(code).hexdigest(), r['source_body_sha256'])
            masked = {i for x in r['relocations'] for i in range(x['offset'], x['offset']+4)}
            self.assertTrue(all(a == b for i, (a, b) in enumerate(zip(code, body, strict=True)) if i not in masked))
            for x in r['relocations']:
                self.assertEqual(code[x['offset']:x['offset']+4], bytes(4))
            for p in r['placements']:
                value, = struct.unpack_from('<i', body, p['offset'])
                self.assertEqual(r['start']+p['offset']+4+value, p['destination'])
                placed += 1
            at += len(body)
        self.assertEqual((at, placed), (len(self.code), 994))

    def test_units_are_distinct_and_exclude_scopes(self):
        for key in ('pop', 'collector', 'destroy', 'display', 'vtable'):
            self.assertEqual(len({u[key] for u in self.table}), 4)
        starts = {r['start'] for r in self.rows}
        helpers = {u[k] for u in self.table for k in ('pop', 'collector', 'destroy', 'display')}
        helpers |= {v for u in self.table for v in u['debug'].values()}
        self.assertFalse(starts & helpers)
        self.assertNotIn(placer.RESERVED, starts)

    def test_a_scope_cannot_supply_its_own_constant(self):
        row = next(r for r, plan in zip(self.rows, placer.predict(self.rows, self.table, self.target))
                   if any(k == 'constant' for k, _ in plan.values()))
        alone, = placer.predict([row], self.table, self.target)
        self.assertFalse([k for k, _ in alone.values() if k == 'constant'])


if __name__ == '__main__':
    unittest.main()
