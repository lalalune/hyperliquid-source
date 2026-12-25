import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / "research/work-items/RE-002-node115-i11390-schedule-order"


class ScheduleOrder(unittest.TestCase):
    def test_outputs_reproduce(self):
        subprocess.run([sys.executable, str(P / "sched.py")], check=True, capture_output=True)

    def test_rows(self):
        rows = json.loads((P / "records.json").read_text())["rows"]
        self.assertEqual([r["normalized_multiset_equal"] for r in rows], [True, True, False, True])
        self.assertFalse(any(r["normalized_sequence_equal"] for r in rows))
        self.assertEqual([r["positions_out_of_order"] for r in rows], [7, 4, 2, 2])


if __name__ == "__main__":
    unittest.main()
