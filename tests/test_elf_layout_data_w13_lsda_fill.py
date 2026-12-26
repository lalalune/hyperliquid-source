"""Tests for RE-002 #11364 elf-layout-data w13 .gcc_except_table zero fill."""
import hashlib
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11364-elf-layout-data-w13-lsda-fill"
NODE = ROOT / "artifacts/node/115/hl-node"


class TestElfLayoutDataW13LsdaFill(unittest.TestCase):
    def test_manifest_sha256(self):
        lines = [l.strip() for l in (PACKET / "MANIFEST.sha256").read_text().splitlines() if l.strip()]
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in lines}, {'README.md', 'fill.bin', 'offline.log', 'probe/p.rs', 'records.tsv', 'register.py', 'summary.json'})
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

    def test_fill_is_zero_and_rows_end_on_four(self):
        fill = (PACKET / "fill.bin").read_bytes()
        self.assertEqual(fill, bytes(len(fill)))
        rows = (PACKET / "records.tsv").read_text().splitlines()[1:]
        self.assertEqual(sum(int(r.split("\t")[1]) for r in rows), len(fill))
        for r in rows:
            va, size, table, _ = r.split("\t")
            va, size, table = int(va, 16), int(size), int(table, 16)
            self.assertTrue(1 <= size <= 3 and (va + size) % 4 == 0 and table < va, r)


if __name__ == "__main__":
    unittest.main()
