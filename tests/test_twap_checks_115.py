"""RE-006: the four upper copies of the TWAP check, and the controls that must fail."""
import importlib.util
import json
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-node115-alt-twap-checks-5a18b30'
SPEC = importlib.util.spec_from_file_location('twap_checks_verify_115', PACKET / 'verify.py')
V = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(V)


class TwapChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = V.Target((V.ROOT / V.PLAN['target']).read_bytes())
        cls.bodies = (PACKET / 'bodies.bin').read_bytes()
        cls.document = json.loads((PACKET / 'records.json').read_text(encoding='utf-8'))

    def test_records(self):
        V.check(self.target, self.bodies, self.document)
        self.assertEqual({r['start']: r['end'] - r['start'] for r in self.document['records']},
                         {0x5a18b30: 3244, 0x5a197e0: 3244, 0x5a1a490: 3078, 0x5a1b0a0: 3078})

    def test_layouts_are_not_interchangeable(self):
        rows = {r['start']: r for r in self.document['records']}
        short, long = rows[0x5a18b30], rows[0x5a197e0]
        body = self.bodies[short['source_offset']:short['source_offset'] + 3244]
        result = V.compare(body, self.target.body(long['start']), long['relocations'])
        self.assertFalse(result['relocation_qualified'])
        self.assertEqual(len(result['non_relocation_difference_offsets']), 4)

    def test_controls(self):
        self.assertGreater(sum(V.controls(self.target, self.bodies, self.document).values()), 12000)


if __name__ == '__main__':
    unittest.main()
