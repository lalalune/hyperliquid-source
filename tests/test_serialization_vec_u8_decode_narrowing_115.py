import json
import unittest
from pathlib import Path

PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-node115-serialization-vec-u8-decode-narrowing'


class VecU8DecodeNarrowing115(unittest.TestCase):
    def test_records(self):
        rec = json.loads((PACKET / 'records.json').read_text())
        self.assertEqual(rec['target']['va'], '0x232bd60')
        self.assertEqual(rec['target']['bytes'], 295)
        runs = {r['codegen_units']: r for r in rec['runs']}
        self.assertEqual((runs[16]['hunks'], runs[16]['changed_lines'], runs[16]['rebuilt_bytes']), (3, 23, 293))
        self.assertEqual((runs[1]['hunks'], runs[1]['changed_lines']), (9, 85))
        second = {r['codegen_units']: r for r in rec['second_copy']['runs']}
        self.assertEqual((rec['second_copy']['va'], rec['second_copy']['bytes']), ('0x5824b60', 249))
        self.assertEqual((second[1]['hunks'], second[1]['changed_lines'], second[1]['rebuilt_bytes']), (2, 10, 249))

    def test_log_matches_records(self):
        log = (PACKET / 'offline.log').read_text()
        self.assertIn('codegen-units=16: rebuilt 293 B / 89 insns vs target 295 B / 92 insns; 3 diff hunks, 23 changed lines', log)
        self.assertIn('codegen-units=1: rebuilt 249 B / 77 insns vs target 295 B / 92 insns; 9 diff hunks, 85 changed lines', log)
        self.assertIn('REBUILD OK: matches records.json', log)

    def test_readme_says_partial(self):
        self.assertIn('partial, no byte credit', (PACKET / 'README.md').read_text())


if __name__ == '__main__':
    unittest.main()
