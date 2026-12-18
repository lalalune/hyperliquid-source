import copy
import importlib.util
import json
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3923-risk-oracle-mpcg-l1map-115'
spec = importlib.util.spec_from_file_location('oracle_mpcg_l1map', PACKET / 'replay.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class OracleMpcgFieldTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proof = json.loads((PACKET / 'records.json').read_bytes())
        cls.image = packet.visitors.Image()

    def rows(self):
        for row in self.proof['records']:
            code = self.image.read(row['start'], row['end'] - row['start'], '.text')
            yield row, self.proof['models'][row['model']], code

    def test_population(self):
        self.assertEqual(packet.replay(self.proof['models']), self.proof)
        self.assertEqual((PACKET / 'bodies.bin').read_bytes(), packet.image_of(self.proof['models']))
        rows = self.proof['records']
        self.assertEqual([hex(r['start']) for r in rows], ['0x2e48b30', '0x391ad00', '0x520d3d0'])
        self.assertEqual(sum(r['end'] - r['start'] for r in rows), 894)

    def test_reject_changed_bytes(self):
        for row, model, code in self.rows():
            masked = {f['offset'] + i for f in model['fields'] for i in range(4)}
            for i in set(range(len(code))) - masked:
                bad = code[:i] + bytes([code[i] ^ 1]) + code[i + 1:]
                self.assertIsNone(packet.match(model, bad, row['start'], self.image))

    def test_reject_wrong_key(self):
        for row, model, code in self.rows():
            self.assertEqual(packet.match(model, code, row['start'], self.image), row['edges'])
            wrong = copy.deepcopy(model)
            for f in wrong['fields']:
                if f['role'] == 'text':
                    f['text'] = 'mpcx'
            self.assertIsNone(packet.match(wrong, code, row['start'], self.image))


if __name__ == '__main__':
    unittest.main()
