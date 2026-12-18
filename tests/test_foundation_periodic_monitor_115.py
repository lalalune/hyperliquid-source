import copy
import importlib.util
import json
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-foundation-periodic-monitor'
spec = importlib.util.spec_from_file_location('periodic_monitor', PACKET / 'replay.py')
monitor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(monitor)


class PeriodicMonitorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proof = json.loads((PACKET / 'records.json').read_bytes())
        cls.bodies = (PACKET / 'bodies.bin').read_bytes()

    def row(self, name):
        return next(row for row in self.proof['records'] if row['name'] == name)

    def body(self, row):
        start = row['source_offset']
        return self.bodies[start:start + row['source_size']]

    def test_retained_negative_result(self):
        self.assertEqual(monitor.replay(self.proof['objects'], self.bodies), self.proof)
        outer = self.row('outer')
        self.assertFalse(self.proof['registered'])
        self.assertFalse(outer['matched'])
        self.assertEqual((outer['source_size'], outer['end'] - outer['start']), (469, 430))
        self.assertEqual(outer['comparison']['non_relocation_prefix_differences'], 314)

    def test_original_outer_body(self):
        old = PACKET.parent / "RE-001-node115-foundation-production" / "records.json"
        prior = {row["start"]: row for row in json.loads(old.read_bytes())["unmatched"]}
        outer, timer = self.row("outer"), self.row("timer")
        self.assertEqual(self.body(outer), bytes.fromhex(prior[outer["start"]]["source_hex"]))
        self.assertEqual(prior[timer["start"]]["source_size"], 953)
        self.assertEqual(timer["source_size"], 955)

    def test_timer_and_wait_drop_every_non_relocation_byte(self):
        for name, size, equal in [('timer', 955, 847), ('wait_drop', 126, 102)]:
            row = self.row(name)
            body = self.body(row)
            target = bytes.fromhex(row['target_hex'])
            fields = row['relocations']
            self.assertEqual(len(body), size)
            self.assertTrue(row['matched'])
            self.assertEqual(row['comparison']['equal_non_relocation_bytes'], equal)
            changed = bytearray(body)
            for i in range(len(body)):
                changed[i] ^= 1
                with self.assertRaises(ValueError):
                    monitor.verify_body(bytes(changed), target, fields)
                changed[i] ^= 1
            for i in range(len(fields)):
                shifted = copy.deepcopy(fields)
                shifted[i]['offset'] += 1
                with self.assertRaises(ValueError):
                    monitor.verify_body(body, target, shifted)

    def test_source_corruption_and_relocation_mutation_are_rejected(self):
        for name in ('outer', 'timer', 'wait_drop'):
            row = self.row(name)
            changed = bytearray(self.bodies)
            changed[row['source_offset']] ^= 1
            with self.assertRaisesRegex(ValueError, 'source digest'):
                monitor.replay(self.proof['objects'], bytes(changed))
        objects = copy.deepcopy(self.proof['objects'])
        objects['timer']['relocations'][0]['offset'] += 1
        with self.assertRaises(ValueError):
            monitor.replay(objects, self.bodies)


if __name__ == '__main__':
    unittest.main()
