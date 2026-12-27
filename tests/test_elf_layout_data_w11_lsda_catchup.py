"""Tests for RE-002 #11364 elf-layout-data w11 .gcc_except_table catch-up."""
import hashlib
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11364-elf-layout-data-w11-lsda-catchup"
NODE = ROOT / "artifacts/node/115/hl-node"


class TestElfLayoutDataW11LsdaCatchup(unittest.TestCase):
    def test_manifest_sha256(self):
        lines = [l.strip() for l in (PACKET / "MANIFEST.sha256").read_text().splitlines() if l.strip()]
        self.assertEqual({ln.split(None, 1)[1].strip().lstrip('*') for ln in lines if ln.strip()}, {'lsda.bin', 'offline.log', 'README.md', 'records.tsv', 'register.py', 'summary.json'})
        for line in lines:
            want, rel = line.split(None, 1)
            got = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(got, want, rel)

    @unittest.skipUnless(NODE.exists() and NODE.stat().st_size > 1_000_000, "node #115 binary absent")
    def test_register_check_and_self_test(self):
        for flag in ("--check", "--self-test"):
            out = subprocess.run([sys.executable, "-O", "-B", str(PACKET / "register.py"), flag],
                                 cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, out.stderr + out.stdout)


if __name__ == "__main__":
    unittest.main()
