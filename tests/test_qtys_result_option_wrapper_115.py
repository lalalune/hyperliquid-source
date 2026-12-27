"""Committed evidence of RE-007-i3920-qtys-result-option-wrapper (issue 3920)."""
import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-007-i3920-qtys-result-option-wrapper"


class QtysWrapperTests(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-i3920-qtys-result-option-wrapper/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'offline.log', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/src/err.rs', 'probe/src/main.rs', 'records.json', 'spec.json', 'verify.py'])
        lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        self.assertGreaterEqual(len(lines), 9)
        for line in lines:
            want, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), want, name)

    def test_committed_evidence_and_registry(self):
        run = subprocess.run([sys.executable, str(PACKET / "verify.py")], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("1 windows, 209 bytes, 1 distinct bodies", run.stdout)
        self.assertIn("rejected 201 one-bit changes", run.stdout)
        self.assertIn("PASS 1 registered windows", run.stdout)


if __name__ == "__main__":
    unittest.main()
