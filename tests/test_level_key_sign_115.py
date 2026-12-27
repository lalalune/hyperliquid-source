import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-006-node115-level-key-sign"


class LevelKeySign115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-node115-level-key-sign/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'emulate.log', 'emulate.py', 'vectors.tsv'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_emulation_reproduces_log_and_controls(self):
        run = subprocess.run(
            [sys.executable, "-B", str(PACKET / "emulate.py"), "--self-test"], capture_output=True, text=True
        )
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout, (PACKET / "emulate.log").read_text())
        self.assertEqual(run.stdout.count("-> rejected"), 4)
        self.assertIn("insert 0x5911890 side=0 px=100 -> key 168 -100", run.stdout)
        self.assertIn("insert 0x5911890 side=1 px=100 -> key 200 100", run.stdout)
        self.assertIn("read 00 -> refused Unsigned(0)", run.stdout)


if __name__ == "__main__":
    unittest.main()
