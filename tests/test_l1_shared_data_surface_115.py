import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-i3914-l1-shared-data-surface'
SPEC = importlib.util.spec_from_file_location('l1_shared_data_surface_115', PACKET / 'verify.py')
verify = importlib.util.module_from_spec(SPEC)
sys.modules['l1_shared_data_surface_115'] = verify
SPEC.loader.exec_module(verify)


class L1SharedDataSurface115(unittest.TestCase):
    def test_records_reproduce_and_controls_are_rejected(self):
        records = json.loads((PACKET / 'records.json').read_text())
        live = verify.build(records['windows'])
        verify.check(records, live)
        self.assertEqual(verify.controls(records, live), 5)


if __name__ == '__main__':
    unittest.main()
