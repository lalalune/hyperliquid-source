import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-consensus-arcinner-2c8e830"


class ConsensusArcInnerNegativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.replay = subprocess.run(
            [sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
            text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=180)
        cls.report = json.loads((PACKET / "comparison.json").read_text())

    def test_static_replay(self):
        self.assertEqual(self.replay.returncode, 0, self.replay.stdout)
        self.assertIn("no reconstruction credit", self.replay.stdout)

    def test_exact_negative_differences(self):
        self.assertEqual(self.report["exact_candidates"], 0)
        self.assertFalse(self.report["registered"])
        self.assertEqual({r["name"]: r["differences"] for r in self.report["variants"]}, {
            "eight": [40, 67],
            "nine": [67],
            "boundary": [19, 20, 21, 22, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35,
                         36, 37, 38, 39, 40, 43, 44, 45, 46, 47, 67, 68, 69, 70, 71,
                         72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86,
                         87, 88, 89, 90, 91, 92, 93, 94, 95],
        })

    def test_relocation_and_corruption_controls(self):
        controls = self.report["comparator_controls"]
        self.assertEqual(len(controls["wrong_endpoints"]), 5)
        self.assertTrue(all(row["differences"] for row in controls["wrong_endpoints"]))
        self.assertEqual(controls["rejected_single_byte_mutations"], 199)
        self.assertEqual(controls["rejected_length_controls"], 2)
        self.assertIn("not emitted source", controls["note"])


if __name__ == "__main__":
    unittest.main()
