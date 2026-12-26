"""Tests for RE-006 node #115 orderbook FDE wave 3 (36 Book::serialize + field FDEs)."""
import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-006-node115-orderbook-fde-wave3"


class TestOrderbookFdeWave3Node115(unittest.TestCase):
    def test_manifest_and_zero_registry_lockfile(self):
        lock_txt = (PACKET / "harness" / "Cargo.lock").read_text()
        self.assertNotIn("registry+", lock_txt)
        manifest = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in manifest if line.strip()}, {'README.md', 'bodies.bin', 'offline.log', 'records.json', 'verify.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/lib.rs', 'harness/src/main.rs'})
        for line in manifest:
            digest, rel = line.split(None, 1)
            actual = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, digest, f"Digest mismatch for {rel}")

    def test_verify_self_test(self):
        res = subprocess.run(
            [sys.executable, "-O", "-B", str(PACKET / "verify.py"), "--self-test"],
            cwd=str(ROOT), capture_output=True, text=True, check=True,
        )
        self.assertIn("PASS: windows=36/36, bytes=16383", res.stdout)
        self.assertIn("non_reloc_diffs=0", res.stdout)
        self.assertIn("registry_deps=0", res.stdout)
        self.assertIn("controls=6/6 rejected", res.stdout)


if __name__ == "__main__":
    unittest.main()
