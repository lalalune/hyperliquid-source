import importlib.util
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-i3926-round-latency"
spec = importlib.util.spec_from_file_location("round_latency_2004", PACKET / "model.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

import unittest


class InputsExact(unittest.TestCase):
    def test_duplicate_vote_refused(self):
        with self.assertRaisesRegex(ValueError, "duplicate vote"):
            v.run(None, "ring", "ring", "ring", 0, 0, 0,
                  [(1, 0), (1, 1)], [1, 2], 1)

    def test_duplicate_member_and_layout_refused(self):
        with self.assertRaisesRegex(ValueError, "duplicate member"):
            v.run(None, "ring", "ring", "ring", 0, 0, 0, [], [1, 1], 1)
        with self.assertRaisesRegex(ValueError, "layout"):
            v.run(None, "tre", "ring", "ring", 0, 0, 0, [], [1], 1)


if __name__ == "__main__":
    unittest.main()
