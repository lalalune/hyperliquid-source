# SPDX-License-Identifier: MIT
"""Clock -> retained rounds -> projected latency, with the #115 image read only as data."""
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-i3926-round-latency"


class RoundLatency(unittest.TestCase):
    def test_target_and_branch_controls(self):
        result = subprocess.check_output(
            [sys.executable, "-B", PACKET / "model.py"], cwd=ROOT, text=True
        )
        self.assertEqual(result, (PACKET / "model.log").read_text(encoding='utf-8'))
        self.assertEqual(result.count(" x8 "), 14)
        self.assertEqual(result.count(" ring only"), 3)
        self.assertEqual(result.count(" tree only"), 3)
        self.assertIn("premature demotion detected", result)

    def test_retention_in_the_base_crate(self):
        name = "clock_to_projection_matches_the_instruction_model"
        with tempfile.TemporaryDirectory() as target:
            run = subprocess.run([
                "cargo", "+1.95.0", "test", "--locked", "--offline", "--message-format", "short",
                "--manifest-path", ROOT / "src/node115-base/Cargo.toml", "--target-dir", target,
                "--test", "latency_rounds", "--", "--exact", name, "--color", "never",
            ], cwd=ROOT, text=True, capture_output=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn(f"test {name} ... ok", run.stdout)
        self.assertIn("1 passed; 0 failed", run.stdout)

    def test_evidence_is_pinned_once(self):
        files = sorted((p for p in PACKET.iterdir() if p.is_file() and p.name != "MANIFEST.sha256"),
                       key=lambda p: p.name)
        self.assertEqual((PACKET / "MANIFEST.sha256").read_text(encoding='utf-8').splitlines(), [
            f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(ROOT).as_posix()}" for p in files
        ])


if __name__ == "__main__":
    unittest.main()
