"""Offline verification tests for RE-007-node115-dex-registry-cgu-unwind-identity."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-007-node115-dex-registry-cgu-unwind-identity"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


class TestDexRegistryCguUnwindIdentity115(unittest.TestCase):
    def test_verify_self_test_and_manifest(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"verify.py failed:\n{proc.stdout}\n{proc.stderr}")
        self.assertIn("PASS:", proc.stdout)
        self.assertIn("negative_controls=7/7", proc.stdout)

        # Verify MANIFEST.sha256 pins every listed file accurately
        manifest_lines = [
            line.strip()
            for line in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertGreaterEqual(len(manifest_lines), 3)
        for line in manifest_lines:
            expected_hash, rel = line.split(None, 1)
            actual = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            import pathlib
            self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-node115-dex-registry-cgu-unwind-identity/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'offline.log', 'records.json', 'verify.py'])
            self.assertEqual(actual, expected_hash, f"MANIFEST mismatch for {rel}")

    def test_records_schema_and_zero_registry_claim(self) -> None:
        rec = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        self.assertEqual(rec["component"], "dex-registry")
        self.assertEqual(rec["target"]["sha256"], TARGET_SHA256)
        self.assertEqual(rec["toolchain"]["crates_io_registry_entries"], 0)
        summary = rec["summary"]
        self.assertEqual(summary["eh_frame_hdr_exact"], summary["total_windows"])
        self.assertEqual(summary["cie_exact"], summary["total_windows"])
        self.assertEqual(summary["cfa_exact_linked"], summary["total_windows"])
        self.assertEqual(summary["lsda_exact"], summary["zplr_windows"])
        self.assertGreaterEqual(summary["total_windows"], 200)
        self.assertGreaterEqual(summary["zplr_windows"], 80)
        self.assertGreater(summary["lsda_bytes"], 5000)


if __name__ == "__main__":
    unittest.main()
