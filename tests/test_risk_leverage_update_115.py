"""Node 115 leverage update 0x44831a0: extent-mismatch comparison, no byte credit."""
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research" / "work-items" / "RE-007-node115-risk-leverage-update"
EXPECTED = ("0x44831a0..0x44834f3: extent mismatch, target FDE 851 B, built "
            "leverage_update_l1::update_leverage 1125 B; target direct calls ['0x4717860', '0x47172c0', '0x3ed2d10']")


def run(*args):
    return subprocess.run([sys.executable, str(PACKET / "verify.py"), *args], cwd=ROOT,
                          capture_output=True, text=True, check=False)


def can_rebuild():
    if not shutil.which("cargo") or not shutil.which("readelf") or not shutil.which("objdump"):
        return False
    probe = subprocess.run(["rustc", "+1.95.0", "--version"], capture_output=True, text=True, check=False)
    return probe.returncode == 0 and probe.stdout.startswith("rustc 1.95.0 ")


class LeverageUpdate115Test(unittest.TestCase):
    def test_committed_body_is_checked(self):
        proc = run()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(EXPECTED, proc.stdout)

    @unittest.skipUnless(can_rebuild(), "cargo/rustc 1.95.0 unavailable")
    def test_rebuild_is_identical(self):
        proc = run("--rebuild")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("rebuilt twice identical", proc.stdout)

    def test_window_is_extent_mismatch_not_credited(self):
        doc = json.loads((PACKET / "records.json").read_text())
        rec, = doc["records"]
        self.assertEqual((rec["start"], rec["end"], rec["target_fde_bytes"]), (0x44831A0, 0x44834F3, 851))
        self.assertNotEqual(rec["built_bytes"], rec["target_fde_bytes"])
        self.assertIsNone(rec["relocations"])
        windows = json.loads((ROOT / "research" / "byte-windows.json").read_text())["windows"]
        ours = [w for w in windows if w["id"] == rec["id"]]
        self.assertEqual(len(ours), 1)
        self.assertEqual(ours[0]["comparison_mode"], "extent-mismatch")


if __name__ == "__main__":
    unittest.main()
