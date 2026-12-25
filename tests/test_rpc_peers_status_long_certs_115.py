import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i11360-rpc-peers-status-long-certs-w1"


class TestRpcPeersStatusLongCerts115(unittest.TestCase):
    def test_manifest_sha256(self):
        manifest = PACKET / "MANIFEST.sha256"
        lines = [line.strip() for line in manifest.read_text().splitlines() if line.strip()]
        self.assertGreaterEqual(len(lines), 5)
        for line in lines:
            expected, rel = line.split(None, 1)
            actual = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"checksum mismatch for {rel}")

    def test_verify_self_test(self):
        res = subprocess.run(
            [sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, f"stdout:\n{res.stdout}\nstderr:\n{res.stderr}")
        self.assertIn("PASS: 52 vectors", res.stdout)


if __name__ == "__main__":
    unittest.main()
