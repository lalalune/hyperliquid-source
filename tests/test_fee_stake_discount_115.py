"""RE-004 #115 staking tier discount 0x3c154d0: partial replay (same length, not identical)."""

import hashlib
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-004-node115-stake-discount"


class FeeStakeDiscount115Tests(unittest.TestCase):
    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_recorded_partial(self):
        rec = json.loads((PACKET / "comparison.json").read_text())
        self.assertEqual((rec["start"], rec["end"]), ("0x3c154d0", "0x3c15802"))
        self.assertEqual(rec["length"], rec["target_length"])
        self.assertEqual(rec["raw_equal"], 632)
        self.assertFalse(rec["relocation_qualified"])
        self.assertIn("raw equal 632/818", (PACKET / "offline.log").read_text())

    def test_not_registered(self):
        sys.path.insert(0, str(ROOT / "tools"))
        from byte_progress import load_registry
        starts = {w["start"] for w in load_registry(ROOT)["windows"]}
        self.assertNotIn(0x3c154d0, starts)

    @unittest.skipUnless(shutil.which("rustup"), "needs rustc 1.95.0")
    def test_verify_replay(self):
        p = subprocess.run([sys.executable, str(PACKET / "verify.py")], cwd=ROOT,
                           capture_output=True, text=True, check=False)
        self.assertEqual(p.returncode, 0, p.stderr or p.stdout)
        self.assertIn("raw equal 632/818", p.stdout)
        self.assertIn("relocation-qualified: False", p.stdout)


if __name__ == "__main__":
    unittest.main()
