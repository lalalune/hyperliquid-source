"""Recheck the #115 call edge and exercise the Rust registration path."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-consensus-multistep-trace"


class BlockDisplacement(unittest.TestCase):
    def test_registration_and_commit_share_the_filter(self):
        result = subprocess.check_output([sys.executable, "-B", PACKET / "check_displacement.py"], cwd=ROOT)
        self.assertEqual(result, (PACKET / "displacement.log").read_bytes())

    def test_displacement_changes_subsequent_batch_lookup(self):
        with tempfile.TemporaryDirectory() as target:
            subprocess.run([
                "cargo", "+1.95.0", "test", "--offline", "--locked",
                "--manifest-path", ROOT / "src/node115-consensus/Cargo.toml",
                "--target-dir", target, "--test", "register_batches",
            ], check=True, cwd=ROOT)


if __name__ == "__main__":
    unittest.main()
