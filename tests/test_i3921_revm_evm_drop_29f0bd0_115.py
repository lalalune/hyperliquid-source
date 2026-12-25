"""Recorded comparison for drop_in_place of a revm-context Evm at node 115 0x29f0bd0 (component evm)."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from packet_files import packet_row  # noqa: E402
from byte_progress import load_registry  # noqa: E402

PACKET = ROOT / "research/work-items/RE-011-i3921-revm-evm-drop-29f0bd0"
EXTENTS = [(0x29F0BD0, 0x29F0CD4)]


class EvmDropTest(unittest.TestCase):
    def test_recorded_bodies_and_negative_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("8 negative controls rejected", run.stdout)
        self.assertIn("PASS: 1 FDEs, 260 B compared, 214 raw-equal, 48 relocation bytes, 0 other differences",
                      run.stdout)
        self.assertIn("symbol 0x64df4c0 _RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup", run.stdout)

    def test_registered_windows(self):
        windows = load_registry(ROOT)["windows"]
        for start, end in EXTENTS:
            rows = [r for r in windows if r.get("target") == "node115" and r["start"] < end and r["end"] > start]
            self.assertEqual(len(rows), 1)
            row = rows[0]
            self.assertEqual((row["start"], row["end"], row["component"], row["dependency"]),
                             (start, end, "evm", "vendored-crates"))
            self.assertEqual(packet_row(row, PACKET.name)["evidence"], str((PACKET / "records.json").relative_to(ROOT)))


if __name__ == "__main__":
    unittest.main()
