"""RE-012-i11361-evm-ops-w2: manifest integrity and #115 EVM RPC + ops verification controls."""
import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-012-i11361-evm-ops-w2"


class I11361EvmOpsW2(unittest.TestCase):
    def test_manifest_sha256(self):
        manifest = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i11361-evm-ops-w2/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'offline.log', 'report.json', 'verify.py'])
        self.assertEqual(len(manifest), 4)
        for line in manifest:
            expected_hex, rel_name = line.split("  ", 1)
            actual_hex = hashlib.sha256((PACKET / rel_name).read_bytes()).hexdigest()
            self.assertEqual(actual_hex, expected_hex, f"SHA-256 mismatch for {rel_name}")

    def test_verify_script_and_corruption_controls(self):
        proc = subprocess.run(
            [sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("29/29 EVM methods", proc.stdout)
        self.assertIn("MAX_CONNECTIONS=128", proc.stdout)
        self.assertIn("8/8 corruption controls rejected", proc.stdout)


if __name__ == "__main__":
    unittest.main()
