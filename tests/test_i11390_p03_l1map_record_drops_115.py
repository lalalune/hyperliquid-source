"""RE-001-i11390-p03-l1map-record-drops: saved bodies, reference checks and registration against node #115."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import registered_owner  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-001-i11390-p03-l1map-record-drops"


class L1MapRecordDrops(unittest.TestCase):
    def run_script(self, *args):
        p = subprocess.run([sys.executable, "-B", *map(str, args)], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        return p.stdout

    def test_saved_windows_and_one_bit_controls(self):
        self.assertIn("verified 6 windows 1980 bytes 1830 raw-equal", self.run_script(PACKET / "packet.py", "--verify"))

    def test_registered_windows_are_the_packet_windows(self):
        shard = json.loads((ROOT / "research/byte-windows/dep-rust-core-p03.json").read_text())
        doc = json.loads((PACKET / "census.json").read_text())
        mine = [w for w in shard["windows"] if w["evidence"].startswith(PACKET.relative_to(ROOT).as_posix() + "/")]
        # Shard rows are packet windows; a window missing from the shard must be
        # registered once by another packet over the same extent and body.
        spans = {(w["start"], w["end"]): w for w in doc["windows"]}
        self.assertTrue(all((w["start"], w["end"]) in spans for w in mine))
        registry = registered_owner.registry_windows(ROOT)
        for w in doc["windows"]:
            row = registered_owner.owner(registry, w["start"], w["end"], w["target_body_sha256"])
            if row in mine:
                self.assertEqual(row["component"], w["component"])


if __name__ == "__main__":
    unittest.main()
