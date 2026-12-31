"""Regression checks for the oracle fields copied by the clearinghouse clone."""

import hashlib
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i11362-clearinghouse-oracle"


class ClearinghouseOracle(unittest.TestCase):
    def test_manifest(self):
        names = {
            "README.md", "layout.rs", "layout_probe.py", "named_oracle.rs",
            "offline.log", "oracle_cases.py", "trace_oracle.py",
            "../../../tests/test_clearinghouse_oracle_clone_115.py",
        }
        expected = "".join(
            hashlib.sha256((PACKET / name).read_bytes()).hexdigest() + "  " + name + "\n"
            for name in sorted(names)
        )
        self.assertEqual((PACKET / "MANIFEST.sha256").read_bytes(), expected.encode())

    def test_clearinghouse_oracle(self):
        # The state reader patches its decoder. Keep those imports in a child.
        result = subprocess.check_output(
            [sys.executable, "-B", str(PACKET / "trace_oracle.py")], cwd=ROOT, text=True,
        )
        self.assertIn("explicit 83959 2b38ffa6e5b9bcaa", result)
        self.assertIn("canonical 83783 097e252102d3101a", result)
        self.assertIn("swapped 83783 82265cb1c3adb957", result)
        self.assertIn("eight price triples, 40 writer arguments, 24 map copies", result)
        self.assertIn("195 fresh blocks, 22 oracle owners", result)
        self.assertIn("equal-price sibling alias rejected", result)
        self.assertIn("both 65-entry map headers swapped and restored", result)
        self.assertIn("wrong third nanosecond load rejected", result)


if __name__ == "__main__":
    unittest.main()
