import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-007-i3920-transfer-checks'
WANT = {'0x2a83ae0': (872, 788, 21), '0x2a88650': (971, 849, 31)}
spec = importlib.util.spec_from_file_location('dex_transfer_checks_check', PACKET / 'check.py')
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


class DexTransferChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = check.verify()
        cls.node = check.Node()

    def test_extents_and_raw_counts(self):
        self.assertEqual({r['address']: (r['size'], r['raw_equal_bytes'], len(r['relocations'])) for r in self.doc['records']}, WANT)

    def test_changed_operand_is_found(self):
        for r in self.doc['records']:
            for field, operand in zip(r['relocations'], r['operands']):
                moved = dict(field, addend=field['addend'] + 1)
                self.assertNotEqual(hex(check.destination(self.node, r['start'], moved)), operand['destination'])

    def test_no_operand_is_wrong_or_unknown(self):
        for r in self.doc['records']:
            for operand in r['operands']:
                self.assertNotIn(operand['status'], ('WRONG', 'UNKNOWN', 'DIFFERENT DATA'))

    def test_registered(self):
        rows = {w['id']: w for w in json.loads((ROOT / 'research/byte-windows/seven-dex-registry-02-1226.json').read_text())['windows']}
        found = {w['start'] for w in rows.values() if 'RE-007-i3920-transfer-checks' in w['evidence']}
        self.assertEqual(found, {r['start'] for r in self.doc['records']})


if __name__ == '__main__':
    unittest.main()
