import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-staking-address-set-writers"


class TestNode115StakingAddressSetWriters(unittest.TestCase):
    def test_static_verify(self):
        res = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--static"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertIn("controls rejected: 1280 byte changes, 26 destinations", res.stdout)

    def test_complete_extents(self):
        rows = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual([(r["start"], r["end"]) for r in rows],
                         [(0x41516C0, 0x4151974), (0x41730D0, 0x4173384)])
        for row in rows:
            self.assertEqual(row["comparison"]["non_relocation_difference_offsets"], [])

    def test_no_registry_dependencies(self):
        self.assertNotIn("registry+", (PACKET / "harness/Cargo.lock").read_text())


if __name__ == "__main__":
    unittest.main()
