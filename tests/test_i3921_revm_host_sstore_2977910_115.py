"""Recorded comparison for revm-context Host::sstore_skip_cold_load at node 115 0x2977910 and 0x2977cd0 (component evm)."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from replaced_rows import packet_rows  # noqa: E402
sys.path.insert(0, str(ROOT / "tools"))
from packet_files import packet_row  # noqa: E402
from byte_progress import load_registry  # noqa: E402

PACKET = ROOT / "research/work-items/RE-011-i3921-revm-host-sstore-2977910"
EXTENTS = [(0x2977910, 0x2977CC4), (0x2977CD0, 0x2978084)]


class HostSstoreTest(unittest.TestCase):
    def test_recorded_bodies_and_negative_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("8 negative controls rejected", run.stdout)
        self.assertIn("PASS: 2 FDEs, 1896 B compared, 1864 raw-equal, 32 relocation bytes, 0 other differences",
                      run.stdout)
        self.assertIn("symbol 0x64dfa78 _RNvNtNtCs1dAhI8nN8wz_8foldhash4seed6global19GLOBAL_SEED_STORAGE", run.stdout)

    def test_registered_windows(self):
        windows = load_registry(ROOT)["windows"]
        for start, end in EXTENTS:
            rows = [r for r in windows if r.get("target") == "node115" and r["start"] < end and r["end"] > start]
            self.assertEqual(len(rows), 1)
            row, = packet_rows(ROOT, rows, PACKET.name)
            self.assertEqual((row["start"], row["end"], row["component"], row["dependency"]),
                             (start, end, "evm", "vendored-crates"))
            self.assertEqual(packet_row(row, PACKET.name)["evidence"], str((PACKET / "records.json").relative_to(ROOT)))


if __name__ == "__main__":
    unittest.main()
