"""Replay the static anchors behind `CValidatorAction` in hl-node blocks."""
import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-010-i3929-validator-actions"


class ValidatorActions(unittest.TestCase):
    def test_anchors_match_and_reject_changed_bytes(self):
        run = subprocess.run([sys.executable, PACKET / "check.py"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("38 anchors match, and each rejects a changed byte", run.stdout)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-i3929-validator-actions/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'check.py', 'offline.log'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
