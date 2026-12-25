"""RE-004 (#3908): node #115 `assets` deployer check of spot deploy actions, 0x55cee20 and 0x55cf140."""
import copy
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-004-i3908-spot-deployer-check'


class SpotDeployerCheckTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('i3908_spot_deployer_check', PACKET / 'census.py')
        cls.census = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.census)
        cls.target = cls.census.Target()
        cls.doc = json.loads((PACKET / 'windows.json').read_text(encoding='utf-8'))
        cls.bodies = (PACKET / 'bodies.bin').read_bytes()
        cls.rows = cls.doc['relocations']

    def body(self, i):
        return self.bodies[786 * i:786 * (i + 1)]

    def test_both_functions_match(self):
        results = self.census.verify(self.target)
        self.assertEqual([(r['bytes'], r['raw_equal_bytes']) for r in results], [(786, 735), (786, 737)])
        self.assertEqual([len(r) for r in self.rows], [16, 16])

    def test_any_corrupted_byte_outside_relocations_fails(self):
        for i in range(2):
            masked = {r['offset'] + k for r in self.rows[i] for k in range(4)}
            for at in set(range(786)) - masked:
                bad = bytearray(self.body(i))
                bad[at] ^= 1
                with self.assertRaises(ValueError):
                    self.census.check(self.target, bytes(bad), self.rows[i], i)

    def test_corrupted_relocation_field_fails_the_digest(self):
        bad = bytearray(self.bodies)
        bad[self.rows[0][0]['offset']] ^= 1
        with self.assertRaisesRegex(ValueError, 'digest'):
            self.census.verify(self.target, bytes(bad))

    def test_wrong_destination_fails(self):
        for i in range(2):
            for k in range(16):
                rows = copy.deepcopy(self.rows[i])
                rows[k]['addend'] += 1
                with self.subTest((i, k)), self.assertRaises((ValueError, KeyError)):
                    self.census.check_fields(self.target, rows, i)

    def test_wrong_jump_table_entry_fails(self):
        for k in range(16):
            rows = copy.deepcopy(self.rows[0])
            rows[0]['table'][k] ^= 1
            with self.subTest(k), self.assertRaises(ValueError):
                self.census.check_fields(self.target, rows, 0)

    def test_the_functions_are_not_interchangeable(self):
        with self.assertRaisesRegex(ValueError, 'outside relocations'):
            self.census.check(self.target, self.body(0), self.rows[0], 1)

    def test_registered_windows(self):
        shard = json.loads((ROOT / 'research/byte-windows/assets-p02.json').read_text(encoding='utf-8'))
        ids = [w['id'] for w in self.doc['windows']]
        self.assertEqual([w for w in shard['windows'] if w['id'] in ids], self.doc['windows'])
        pins = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding='utf-8'))['evidence_sha256']
        for name in ('bodies.bin', 'windows.json'):
            path = PACKET / name
            self.assertEqual(pins[path.relative_to(ROOT).as_posix()], hashlib.sha256(path.read_bytes()).hexdigest())


if __name__ == '__main__':
    unittest.main()
