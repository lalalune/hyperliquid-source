import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = ROOT / "research/work-items/RE-012-node115-transport-encode-and-diag-twins"
VERIFY_PY = PACKET_DIR / "verify.py"
MANIFEST = PACKET_DIR / "MANIFEST.sha256"


class TransportEncodeAndDiagTwins115Tests(unittest.TestCase):
    def test_verify_self_test(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(VERIFY_PY), "--self-test"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
        self.assertIn("PASS: 21 transport FDEs (+4,804 B", proc.stdout)
        self.assertIn("5/5 controls rejected", proc.stdout)

    def test_manifest_sha256(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-transport-encode-and-diag-twins/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'offline.log', 'records.json', 'verify.py', 'windows.json'])
        self.assertTrue(MANIFEST.is_file(), "Missing MANIFEST.sha256")
        entries = []
        for raw_line in MANIFEST.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line:
                continue
            digest, rel = line.split("  ", 1)
            target = PACKET_DIR / rel
            self.assertTrue(target.is_file(), f"Missing manifest entry: {rel}")
            actual = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(actual, digest, f"SHA-256 mismatch for {rel}")
            entries.append(rel)
        self.assertGreaterEqual(len(entries), 4)


if __name__ == "__main__":
    unittest.main()
