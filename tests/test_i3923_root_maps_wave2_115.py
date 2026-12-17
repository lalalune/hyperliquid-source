import copy
import importlib.util
import json
from pathlib import Path
import struct
import unittest

PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3923-abci-root-maps-wave2-115'
spec = importlib.util.spec_from_file_location('root_maps_wave2', PACKET / 'replay.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)
maps = packet.maps


class RootMapsWave2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proof = json.loads((PACKET / 'records.json').read_bytes())
        cls.image = maps.visitors.Image()

    def code(self, row):
        return self.image.read(row['start'], row['end'] - row['start'], '.text')

    def test_population(self):
        self.assertEqual(packet.replay(self.proof['models']), self.proof)
        self.assertEqual((PACKET / 'bodies.bin').read_bytes(), maps.image_of(self.proof['models']))
        rows = self.proof['records']
        self.assertEqual((len(rows), len(self.proof['models'])), (45, 28))
        self.assertEqual(sum(r['end'] - r['start'] for r in rows), 42892)
        self.assertEqual(sum(r['in_descriptor'] for r in rows), 1)

    def test_reject_wrong_leaf_or_node_sizes(self):
        for row in self.proof['records']:
            m, code = self.proof['models'][row['model']], self.code(row)
            self.assertEqual(maps.match(m, code, row['start'], self.image), row['edges'])
            wrong = {**m, 'node': [m['node'][0] + 8, m['node'][1] + 8]}
            self.assertIsNone(maps.match(wrong, code, row['start'], self.image))
            wrong = copy.deepcopy(m)
            next(f for f in wrong['fields'] if 'leaf' in f)['leaf'][1] += 8
            self.assertIsNone(maps.match(wrong, code, row['start'], self.image))

    def test_call_sites_reach_the_visitor(self):
        for row in self.proof['records']:
            for site in row['sites']:
                code = self.image.read(site, 5, '.text')
                self.assertIn(code[0], (0xE8, 0xE9))
                self.assertEqual(site + 5 + struct.unpack('<i', code[1:])[0], row['start'])

    def test_reject_body_changes(self):
        row = self.proof['records'][0]
        m, code = self.proof['models'][row['model']], self.code(row)
        masked = {f['offset'] + i for f in m['fields'] for i in range(4)}
        for i in set(range(len(code))) - masked:
            bad = code[:i] + bytes([code[i] ^ 1]) + code[i + 1:]
            self.assertIsNone(maps.match(m, bad, row['start'], self.image))


if __name__ == '__main__':
    unittest.main()
