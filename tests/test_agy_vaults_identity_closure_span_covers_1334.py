"""Regression: agy vaults span_covers/check_code_overlaps must not stop at neighbours."""
import importlib.util, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-agy-vaults-identity-closure"
spec = importlib.util.spec_from_file_location("agy_vaults_mod", PACKET / "verify.py")
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
class SpanCovers(unittest.TestCase):
    def test_long_span_behind_many_small_spans(self):
        spans = [(0, 1000)] + [(10 + i, 11 + i) for i in range(20)]
        self.assertTrue(mod.span_covers(spans, [s for s, _ in spans], 500))
    def test_nested_overlaps_counted(self):
        windows = [{"start": s, "end": e, "id": str(s), "target": "node115"}
                   for s, e in ((0, 100), (10, 20), (30, 40))]
        self.assertEqual(mod.check_code_overlaps(windows), 2)
if __name__ == "__main__":
    unittest.main()
