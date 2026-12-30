"""Verify RE-010-node115-agy-wire-delayed-action byte matches, negative controls, and manifest."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-agy-wire-delayed-action"


class TestAgyWireDelayedAction115(unittest.TestCase):
    def test_verify_and_negative_controls(self):
        res = subprocess.run(
            [sys.executable, "-B", str(PACKET / "verify.py"), "--check"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("PASS: 5 functions, 36745 bytes", res.stdout)
        self.assertIn("34229/34229 fixed-equal outside 629 relocations", res.stdout)
        self.assertIn("controls: 34229 fixed-byte flips, 5 reloc-drop, 5 shift-window", res.stdout)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-node115-agy-wire-delayed-action/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'build.sh', 'da_bin.rs', 'da_lib.rs', 'json_driver.rs', 'offline.log', 'records.json', 'verify.py'])
        res = subprocess.run(
            ["sha256sum", "-c", "--quiet", "MANIFEST.sha256"],
            cwd=PACKET,
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)


if __name__ == "__main__":
    unittest.main()
