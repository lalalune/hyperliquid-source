"""Tests for RE-002 #11364 elf-layout-data w6 build.sh / standalone .rs unwind rebuilds."""
import hashlib
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11364-elf-layout-data-w6-buildsh-unwinds"
NODE = ROOT / "artifacts/node/115/hl-node"


class TestElfLayoutDataW6BuildshUnwinds(unittest.TestCase):
    def test_manifest_sha256(self):
        lines = [l.strip() for l in (PACKET / "MANIFEST.sha256").read_text().splitlines() if l.strip()]
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in lines}, {'README.md', 'register.py', 'hdr.py', 'records.tsv', 'fde.bin', 'lsda.bin', 'summary.json', 'offline.log', 'hdr/entries.tsv', 'hdr/hdr.bin', 'hdr/summary.json'})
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

    @unittest.skipUnless(NODE.exists() and NODE.stat().st_size > 1_000_000, "node #115 binary absent")
    def test_hdr_check_and_self_test(self):
        for flag in ("--check", "--self-test"):
            out = subprocess.run([sys.executable, "-O", "-B", str(PACKET / "hdr.py"), flag],
                                 cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, out.stderr + out.stdout)


if __name__ == "__main__":
    unittest.main()
