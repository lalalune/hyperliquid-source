"""Offline verification tests for RE-011-node115-evm-mapped-inventory (node #115)."""
from __future__ import annotations

import hashlib
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-011-node115-evm-mapped-inventory"


class TestEvmMappedInventory115(unittest.TestCase):
    def test_verify_self_test_passes(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PKT / "verify.py"), "--self-test"],
            cwd=ROOT,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout)
        self.assertIn("OK: evm mapped inventory verified", proc.stdout)
        self.assertIn("6/6 negative controls rejected", proc.stdout)

    def test_manifest_integrity(self) -> None:
        manifest = (PKT / "MANIFEST.sha256").read_text().strip().splitlines()
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-node115-evm-mapped-inventory/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'inventory.tsv', 'records.json', 'verify.py'])
        self.assertGreaterEqual(len(manifest), 4)
        for line in manifest:
            expected, rel = line.split(None, 1)
            actual = hashlib.sha256((PKT / rel.strip()).read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"SHA-256 mismatch for {rel}")


if __name__ == "__main__":
    unittest.main()
