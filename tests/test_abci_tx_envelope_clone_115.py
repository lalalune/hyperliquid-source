import contextlib
import importlib.util
import io
import json
import unittest
from pathlib import Path

ITEMS = Path(__file__).resolve().parents[1] / 'research/work-items'
PACKETS = {'RE-009-abci-tx-envelope-clone': [0x41f8060]}
spec = importlib.util.spec_from_file_location('tx_envelope_compare', ITEMS / 'RE-009-abci-tx-envelope-clone/compare.py')
compare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compare)


class TxEnvelopeCloneTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = compare.base.Target()

    def check(self, doc, pool):
        with contextlib.redirect_stdout(io.StringIO()):
            compare.recheck(self.target, doc, pool)

    def test_saved_comparisons(self):
        for name, starts in PACKETS.items():
            doc = json.loads((ITEMS / name / 'census.json').read_bytes())
            self.assertEqual([r['start'] for r in doc['records']], starts)
            self.assertEqual(doc['target_sha256'], compare.base.SHA)
            self.check(doc, (ITEMS / name / 'bodies.bin').read_bytes())

    def test_damaged_records_are_refused(self):
        for name in PACKETS:
            text, pool = (ITEMS / name / 'census.json').read_bytes(), (ITEMS / name / 'bodies.bin').read_bytes()
            doc = json.loads(text)
            doc['records'][0]['relocations'].pop()
            with self.assertRaises((AssertionError, ValueError)):
                self.check(doc, pool)
            doc = json.loads(text)
            doc['records'][0]['start'] += 1
            with self.assertRaises((AssertionError, ValueError)):
                self.check(doc, pool)
            with self.assertRaises((AssertionError, ValueError)):
                self.check(json.loads(text), bytes([pool[0] ^ 1]) + pool[1:])


if __name__ == '__main__':
    unittest.main()
