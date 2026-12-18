import json
from pathlib import Path
import runpy
import unittest


class DailyLaneTests(unittest.TestCase):
    def test_uncredited_comparison(self):
        folder = Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-i3913-a-daily-lanes'
        api = runpy.run_path(str(folder / 'verify.py'))
        body = (folder / 'candidate.bin').read_bytes()
        report = json.loads((folder / 'records.json').read_text())
        fields = report['compiler_relocations']
        self.assertFalse(report['credited'])
        self.assertEqual(api['analyze'](body, fields), report)
        self.assertEqual(report['raw_equal_bytes'], 768)
        self.assertEqual(fields[5][0], 0x234)
        self.assertEqual(report['target_references'][5]['offset'], 0x237)
        wrong = bytes([body[0] ^ 1]) + body[1:]
        self.assertNotEqual(api['analyze'](wrong, fields), report)
        for candidate, relocations in [(body[:-1], fields), (body, fields[1:])]:
            with self.assertRaises(ValueError):
                api['analyze'](candidate, relocations)
