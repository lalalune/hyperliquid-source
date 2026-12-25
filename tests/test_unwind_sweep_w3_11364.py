import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-i11364-unwind-sweep-w3'
spec = importlib.util.spec_from_file_location('unwind_sweep_w3', PACKET / 'verify.py')
w3 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(w3)


class UnwindSweepW3(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = w3.unwind.load_target()
        cls.rows, cls.records = w3.load()
        cls.known = w3.others(cls.target)

    def test_verdicts_follow_from_node_115(self):
        w3.check(self.target, self.rows, self.records, self.known)

    def test_controls_are_rejected(self):
        w3.controls(self.target, self.rows, self.records, self.known)

    def test_importer_takes_every_row(self):
        merged = w3.registry.import_ledgers(self.target, ROOT)
        for r in self.rows:
            rank = w3.RANK[merged[int(r['start'], 16)]['result']]
            self.assertLessEqual(rank, w3.RANK[r['result']], r['start'])


if __name__ == '__main__':
    unittest.main()
