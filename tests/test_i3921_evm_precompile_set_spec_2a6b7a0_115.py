"""Recorded comparison for the node 115 precompile provider set_spec 0x2a6b7a0."""
from pathlib import Path
import subprocess
import sys
import unittest

from replaced_rows import packet_rows

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402

PACKET = ROOT / "research/work-items/RE-011-i3921-evm-precompile-set-spec-2a6b7a0"


class PrecompileSetSpecTest(unittest.TestCase):
    def test_recorded_body_and_negative_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("9 negative controls rejected", run.stdout)
        self.assertIn("PASS: 1 FDEs, 213 B compared, 193 raw-equal, 20 relocation bytes, 0 other differences", run.stdout)
        self.assertIn("symbol 0x64e7158 ", run.stdout)
        self.assertIn("symbol 0x5bee318 ", run.stdout)
        self.assertIn("constants compared: 1", run.stdout)

    def test_registered_window(self):
        rows = [r for r in load_registry(ROOT)["windows"] if r.get("target") == "node115"
                and r["start"] < 0x2A6B875 and r["end"] > 0x2A6B7A0]
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["start"], rows[0]["end"], rows[0]["component"]), (0x2A6B7A0, 0x2A6B875, "evm"))
        own, = packet_rows(ROOT, rows, PACKET.name)
        self.assertEqual(own["evidence"], str((PACKET / "records.json").relative_to(ROOT)))


if __name__ == "__main__":
    unittest.main()
