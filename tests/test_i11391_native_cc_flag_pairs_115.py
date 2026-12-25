"""Offline verification tests for RE-002-i11391-native-cc-flag-pairs."""
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VERIFY = ROOT / "research/work-items/RE-002-i11391-native-cc-flag-pairs/verify.py"
BUILD_PLAN_VERIFY = ROOT / "research/work-items/RE-002-node115-build-plan/verify.py"


class TestI11391NativeCcFlagPairs115(unittest.TestCase):
    def test_native_cc_flag_pairs_verify(self):
        r = subprocess.run([sys.executable, "-B", str(VERIFY)], capture_output=True, text=True, check=False)
        self.assertEqual(r.returncode, 0, f"verify.py failed:\n{r.stdout}\n{r.stderr}")
        self.assertIn("RE-002-i11391-native-cc-flag-pairs PASS", r.stdout)

    def test_build_plan_and_control(self):
        r1 = subprocess.run([sys.executable, "-B", str(BUILD_PLAN_VERIFY)], capture_output=True, text=True, check=False)
        self.assertEqual(r1.returncode, 0, f"build-plan verify failed:\n{r1.stdout}\n{r1.stderr}")
        r2 = subprocess.run([sys.executable, "-B", str(BUILD_PLAN_VERIFY), "--control"], capture_output=True, text=True, check=False)
        self.assertEqual(r2.returncode, 0, f"build-plan control failed:\n{r2.stdout}\n{r2.stderr}")


if __name__ == "__main__":
    unittest.main()
