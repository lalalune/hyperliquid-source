import copy
import importlib.util
import json
from pathlib import Path
import struct
import unittest

PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3923-abci-root-lists-wave2-115'
spec = importlib.util.spec_from_file_location('root_lists_wave2', PACKET / 'replay.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)
lists = packet.lists


class RootListsWave2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proof = json.loads((PACKET / 'records.json').read_bytes())
        cls.image, cls.groups = lists.visitors.Image(), lists.helpers()

    def code(self, row):
        return self.image.read(row['start'], row['end'] - row['start'], '.text')

    def match(self, model, code, row):
        return lists.match(model, code, row['start'], self.image, self.groups)

    def test_population(self):
        self.assertEqual(packet.replay(self.proof['models']), self.proof)
        self.assertEqual((PACKET / 'bodies.bin').read_bytes(), lists.image_of(self.proof['models']))
        rows = self.proof['records']
        self.assertEqual((len(rows), sum(r['end'] - r['start'] for r in rows)), (26, 10774))
        self.assertFalse(any(r['in_descriptor'] for r in rows))

    def test_reject_wrong_leaf_sizes_and_bytes(self):
        for row in self.proof['records']:
            m, code = self.proof['models'][row['model']], self.code(row)
            self.assertEqual(self.match(m, code, row), row['edges'])
            wrong = copy.deepcopy(m)
            next(f for f in wrong['fields'] if 'leaf' in f)['leaf'][1] += 8
            self.assertIsNone(self.match(wrong, code, row))
            masked = {f['offset'] + i for f in m['fields'] for i in range(4)}
            for i in set(range(len(code))) - masked:
                bad = code[:i] + bytes([code[i] ^ 1]) + code[i + 1:]
                self.assertIsNone(self.match(m, bad, row))

    def test_call_sites_reach_the_visitor(self):
        for row in self.proof['records']:
            for site in row['sites']:
                code = self.image.read(site, 5, '.text')
                self.assertIn(code[0], (0xE8, 0xE9))
                self.assertEqual(site + 5 + struct.unpack('<i', code[1:])[0], row['start'])


if __name__ == '__main__':
    unittest.main()
