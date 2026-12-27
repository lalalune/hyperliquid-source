"""#3912 visitor dispatch including the two misleading body matches."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / 'research/work-items/RE-010-i3912-sidemap-visitors-115'


class SideMapVisitors(unittest.TestCase):
    def test_vtables_and_target_methods(self):
        result = subprocess.run([sys.executable, '-B', str(HERE / 'verify.py'), '--controls'],
                                cwd=ROOT, text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout, (HERE / 'offline.log').read_text())
        self.assertIn('unique code 8 totals (1326, 1170, 43, 7)', result.stdout)
        self.assertIn('unique vtables 6', result.stdout)
        self.assertIn('12 corruptions rejected', result.stdout)

    def test_equal_readers_different_messages(self):
        cases = json.loads((HERE / 'records.json').read_bytes())
        self.assertEqual(cases['target'], 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301')
        for suffix, at, old, new in [('-direct', '97', b'tuple struct SideNames', b'tuple struct SideMap'),
                                     ('', '106', b'a tuple of size 2', b'an array of length 2')]:
            original, array = (cases[name + suffix] for name in ('original', 'array'))
            self.assertEqual(original['reader']['code'], array['reader']['code'])
            for row, expected in ((original, old), (array, new)):
                table = row['tables'][at]
                self.assertEqual(len(bytes.fromhex(table['raw'])), 32)
                self.assertEqual(table['method']['refs'], [['bytes', expected.hex()]])
                self.assertEqual(int.from_bytes(bytes.fromhex(table['method']['code'])[19:23], 'little'),
                                 len(expected))
