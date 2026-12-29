import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i11360-signed-request-json-w1"


class TestSignedRequestJson115(unittest.TestCase):
    def test_manifest_sha256(self):
        manifest = PACKET / "MANIFEST.sha256"
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i11360-signed-request-json-w1/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'controls.json', 'fdes.tsv', 'vectors.tsv', 'verify.py'])
        lines = [ln.strip() for ln in manifest.read_text().splitlines() if ln.strip()]
        self.assertGreaterEqual(len(lines), 5)
        for line in lines:
            expected, rel = line.split(None, 1)
            actual = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"digest mismatch for {rel}")

    def test_verify_self_test(self):
        proc = subprocess.run(
            [sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("6/6 controls verified", proc.stdout)


if __name__ == "__main__":
    unittest.main()
