import copy
import importlib.util
import json
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3923-exchange-locus-row-v-field-115'
spec = importlib.util.spec_from_file_location('locus_row_v', PACKET / 'replay.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class LocusRowVFieldTests(unittest.TestCase):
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
        self.assertEqual([hex(r['start']) for r in rows], ['0x2ce6990', '0x37bd5f0', '0x5ab06f0'])
        self.assertEqual(sum(r['end'] - r['start'] for r in rows), 1002)

    def test_reject_changed_bytes(self):
        for row, model, code in self.rows():
            masked = {f['offset'] + i for f in model['fields'] for i in range(4)}
            for i in set(range(len(code))) - masked:
                bad = code[:i] + bytes([code[i] ^ 1]) + code[i + 1:]
                self.assertIsNone(packet.match(model, bad, row['start'], self.image))

    def test_reject_wrong_callee(self):
        for row, model, code in self.rows():
            self.assertEqual(packet.match(model, code, row['start'], self.image), row['edges'])
            fields = model['fields']
            first = [i for i, f in enumerate(fields) if f['role'] == 'reserve'][0]
            off = fields[first]['offset']
            other = fields[[i for i, f in enumerate(fields) if f['role'] == 'write_uint'][0]]['offset']
            value = int.from_bytes(code[other:other + 4], 'little', signed=True) + other - off
            bad = code[:off] + value.to_bytes(4, 'little', signed=True) + code[off + 4:]
            self.assertIsNone(packet.match(model, bad, row['start'], self.image))


if __name__ == '__main__':
    unittest.main()
