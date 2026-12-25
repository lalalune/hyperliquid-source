"""Tests for RE-002 #11364 elf-layout-data w16: C++ exception tables from GCC object section order."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11364-elf-layout-data-w16-cpp-lsda-layout"
SHARD = ROOT / "research/data-windows/elf-layout-data-w16-gcc-except-table.json"
NODE = ROOT / "artifacts/node/115/hl-node"


class TestElfLayoutDataW16CppLsdaLayout(unittest.TestCase):
    def test_manifest_sha256(self):
        lines = [l.strip() for l in (PACKET / "MANIFEST.sha256").read_text().splitlines() if l.strip()]
        self.assertGreaterEqual(len(lines), 6)
        for line in lines:
            want, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_shard_indexed_and_pinned(self):
        index = json.loads((ROOT / "research/data-windows.json").read_text())
        self.assertIn("research/data-windows/elf-layout-data-w16-gcc-except-table.json", index["shards"])
        for name in ("records.tsv", "lsda.bin"):
            rel = f"research/work-items/{PACKET.name}/{name}"
            self.assertEqual(index["evidence_sha256"][rel], hashlib.sha256((PACKET / name).read_bytes()).hexdigest())
        wins = json.loads(SHARD.read_text())["data_windows"]
        summary = json.loads((PACKET / "summary.json").read_text())
        self.assertEqual(sum(w["size"] for w in wins), summary["bytes"])
        self.assertTrue(all(w["section"] == ".gcc_except_table" and 0x405C1C <= w["address"] < 0x4303E4
                            for w in wins))

    @unittest.skipUnless(NODE.exists() and NODE.stat().st_size > 1_000_000, "node #115 binary absent")
    def test_register_check_and_self_test(self):
        for flag in ("--check", "--self-test"):
            out = subprocess.run([sys.executable, "-O", "-B", str(PACKET / "register.py"), flag],
                                 cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, out.stderr + out.stdout)


if __name__ == "__main__":
    unittest.main()
