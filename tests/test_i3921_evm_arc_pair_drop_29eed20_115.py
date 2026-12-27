"""Recorded comparison for the node 115 two-Arc drop glue 0x29eed20."""
from pathlib import Path
import subprocess
import sys
import unittest

from replaced_rows import packet_rows

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402

PACKET = ROOT / "research/work-items/RE-012-i3921-evm-arc-pair-drop-29eed20"


class ArcPairDropTest(unittest.TestCase):
    def test_recorded_body_and_negative_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("8 negative controls rejected", run.stdout)
        self.assertIn("PASS: 1 FDEs, 65 B compared, 57 raw-equal, 8 relocation bytes, 0 other differences", run.stdout)
        self.assertIn("symbol 0x64e6cd8 ", run.stdout)
        self.assertIn("symbol 0x64e6e78 ", run.stdout)

    def test_registered_window(self):
        rows = [r for r in load_registry(ROOT)["windows"] if r.get("target") == "node115"
                and r["start"] < 0x29EED61 and r["end"] > 0x29EED20]
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["start"], rows[0]["end"], rows[0]["component"]), (0x29EED20, 0x29EED61, "evm"))
        own, = packet_rows(ROOT, rows, PACKET.name)
        self.assertEqual(own["evidence"], str((PACKET / "records.json").relative_to(ROOT)))


if __name__ == "__main__":
    unittest.main()
