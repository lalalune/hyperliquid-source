from __future__ import annotations

import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-node115-storage-mapped-inventory"


class StorageMappedInventory115Tests(unittest.TestCase):
    def test_verify_self_test_passes_and_rejects_negative_controls(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PACKET / "verify.py"), "--self-test"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertIn("PASS:", proc.stdout)
        self.assertIn("controls=6/6 rejected", proc.stdout)

    def test_manifest_sha256(self) -> None:
        manifest = PACKET / "MANIFEST.sha256"
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-node115-storage-mapped-inventory/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'external_callers.tsv', 'inventory.tsv', 'offline.log', 'records.json', 'rocksdb_ffi_surface.tsv', 'verify.py'])
        self.assertTrue(manifest.is_file(), "MANIFEST.sha256 missing")
        lines = [line.strip() for line in manifest.read_text().splitlines() if line.strip()]
        self.assertGreaterEqual(len(lines), 6)
        for line in lines:
            expected, rel = line.split(None, 1)
            target = PACKET / rel
            self.assertTrue(target.is_file(), f"Missing manifest file {rel}")
            actual = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"SHA-256 mismatch for {rel}")


if __name__ == "__main__":
    unittest.main()
