"""Recorded comparison for the node 115 Vec map-collect 0x22b1f80 (alloc SpecFromIterNested::from_iter)."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402
sys.path.insert(0, str(Path(__file__).resolve().parent))  # tests/, for replaced_rows
from replaced_rows import DEPENDENCY_WAVES, unfilled  # noqa: E402

PACKET = ROOT / "research/work-items/RE-012-i3921-alloc-vec-map-collect-22b1f80"


class VecMapCollectTest(unittest.TestCase):
    def test_recorded_body_and_negative_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("8 negative controls rejected", run.stdout)
        self.assertIn("PASS: 1 FDEs, 416 B compared, 392 raw-equal, 24 relocation bytes, 0 other differences", run.stdout)
        self.assertIn("symbol 0x64df4a0 _rjem_sdallocx", run.stdout)
        self.assertIn("symbol 0x64df508 memcpy", run.stdout)

    def test_registered_window(self):
        rows = [unfilled(r, DEPENDENCY_WAVES) for r in load_registry(ROOT)["windows"] if r.get("target") == "node115"
                and r["start"] < 0x22B2120 and r["end"] > 0x22B1F80]
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["start"], rows[0]["end"], rows[0]["component"]), (0x22B1F80, 0x22B2120, "foundation"))
        self.assertEqual(rows[0]["dependency"], "rust-alloc")
        self.assertEqual(rows[0]["evidence"], str((PACKET / "records.json").relative_to(ROOT)))


if __name__ == "__main__":
    unittest.main()
