"""Replay the two allocator layouts and exercise their capacity sequences."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class GrowthFloors(unittest.TestCase):
    def test_rebuild(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3906-growth-floors"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines()[-1], b"registered 2 199 188 183")
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "growth"
            subprocess.run(["rustc", "+1.95.0", "--test", "--edition=2021",
                            str(packet / "probe.rs"), "-o", str(exe)], check=True, cwd=root)
            subprocess.run([str(exe)], check=True, cwd=tmp)
