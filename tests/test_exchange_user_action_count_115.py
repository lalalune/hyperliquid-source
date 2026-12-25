"""Offline checks for the node 115 exchange per-user action count."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-exchange-user-action-count"


class UserActionCount115(unittest.TestCase):
    def test_static_comparison_and_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--static"],
                             capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertTrue(run.stdout.endswith("PASS\n"), run.stdout)
        self.assertIn("--static\n" + run.stdout, (PACKET / "offline.log").read_text())

    def test_windows_are_registered_once(self):
        records = json.loads((PACKET / "records.json").read_text())["records"]
        shard = json.loads((ROOT / "research/byte-windows/exchange-p01.json").read_text())["windows"]
        def _has_ev(w):
            cur = w
            while isinstance(cur, dict):
                if cur.get("evidence", "").startswith(str(PACKET.relative_to(ROOT)) + "/"):
                    return True
                cur = cur.get("prior_candidate")
            return False
        mine = [w for w in shard if _has_ev(w)]
        self.assertEqual(sorted((w["start"], w["end"]) for w in mine), sorted((r["start"], r["end"]) for r in records))


if __name__ == "__main__":
    unittest.main()
