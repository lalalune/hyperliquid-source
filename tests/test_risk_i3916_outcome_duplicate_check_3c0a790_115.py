import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORK_ITEM = ROOT / "research/work-items/RE-007-i3916-outcome-duplicate-check-3c0a790"
VERIFY = WORK_ITEM / "verify.py"


class RiskOutcomeDuplicateCheck3c0a790Test(unittest.TestCase):
    def test_verify_915b_and_controls(self) -> None:
        r = subprocess.run(
            [sys.executable, "-B", "-O", str(VERIFY), "--check"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r.returncode, 0, msg=f"verify.py failed:\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}")
        payload = json.loads(r.stdout.strip().splitlines()[-1])
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["windows"], 1)
        self.assertEqual(payload["bytes"], 915)
        self.assertEqual(payload["raw_equal_bytes"], 911)
        self.assertEqual(payload["relocation_bytes"], 4)
        self.assertEqual(payload["surviving_relocations"], 1)
        self.assertEqual(payload["placed_relocations"], 14)


if __name__ == "__main__":
    unittest.main()
