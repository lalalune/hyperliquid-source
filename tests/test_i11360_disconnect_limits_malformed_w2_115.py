"""Unit tests for RE-012-i11360-disconnect-limits-malformed-w2 (Issue #11360 Slice 2)."""
import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research" / "work-items" / "RE-012-i11360-disconnect-limits-malformed-w2"
ARTIFACT = ROOT / "artifacts" / "node" / "115" / "hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


class TestI11360DisconnectLimitsMalformedW2(unittest.TestCase):
    def test_manifest_sha256(self):
        manifest = PACKET / "MANIFEST.sha256"
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i11360-disconnect-limits-malformed-w2/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'controls.json', 'offline.log', 'read.tsv', 'verify.py', 'wire.tsv'])
        self.assertTrue(manifest.is_file())
        lines = [l.strip() for l in manifest.read_text().splitlines() if l.strip()]
        self.assertGreaterEqual(len(lines), 5)
        for line in lines:
            expected, rel = line.split(None, 1)
            rel = rel.lstrip("*")
            target = PACKET / rel
            self.assertTrue(target.is_file(), f"missing manifest entry: {rel}")
            actual = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"digest mismatch for {rel}")

    def test_verify_self_test_against_pinned_115(self):
        if not ARTIFACT.is_file() or ARTIFACT.stat().st_size != 105896032:
            self.skipTest("pinned node #115 artifact not materialized")
        proc = subprocess.run(
            [sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(TARGET_SHA, proc.stdout)
        self.assertIn("rows=35 accepted=10 rejected=24 closed=1 controls=3", proc.stdout)


if __name__ == "__main__":
    unittest.main()
