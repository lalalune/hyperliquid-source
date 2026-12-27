import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / "research" / "work-items" / "RE-011-i3918-evm-state-and-fork-boundaries-115"


class TestEvmI3918StateAndForkBoundaries115(unittest.TestCase):
    def test_verify_packet_and_negative_controls(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", str(PACKET_DIR / "verify.py")],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertIn("5 FDEs, 11 anchors", proc.stdout)
        self.assertIn("4 negative controls", proc.stdout)

    def test_manifest_sha256_entries(self) -> None:
        manifest = PACKET_DIR / "MANIFEST.sha256"
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3918-evm-state-and-fork-boundaries-115/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'records.json', 'verify.py'])
        self.assertTrue(manifest.is_file(), "MANIFEST.sha256 missing")
        proc = subprocess.run(
            ["sha256sum", "-c", str(manifest)],
            cwd=PACKET_DIR,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()
