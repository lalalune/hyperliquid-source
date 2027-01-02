"""Out-of-line IndexMap clones of node #115 (issue 3912)."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import registered_owner  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-i3912-seqmap-clones"


class SeqMapClones(unittest.TestCase):
    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text(encoding='utf-8').splitlines():
            want, name = line.split("  ", 1)
            self.assertNotIn("target", Path(name).parts, name)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), want, name)

    def test_stored_windows(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "clones.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn(EXPECT, run.stdout)

    def test_registered_once(self):
        plan = json.loads((PACKET / "plan.json").read_text(encoding='utf-8'))
        rows = json.loads((ROOT / "research/byte-windows" / plan["shard"]).read_text(encoding='utf-8'))["windows"]
        stored = json.loads((PACKET / "census.json").read_text(encoding='utf-8'))["windows"]
        # Every shard row is a packet window; a window missing from the shard
        # must be registered once by another packet over the same extent and body.
        spans = [(w["start"], w["end"]) for w in stored]
        self.assertTrue(all((row["start"], row["end"]) in spans for row in rows))
        windows = registered_owner.registry_windows(ROOT)
        for w in stored:
            row = registered_owner.owner(windows, w["start"], w["end"], w["target_body_sha256"])
            if row in rows:
                self.assertEqual((row["component"], row.get("dependency")), (w["component"], w["dependency"]))


EXPECT = "15 windows 6615 bytes 5941 raw-equal 9 bodies"

if __name__ == "__main__":
    unittest.main()
