import hashlib
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-001-i11364-evm-rpc-batch4-unwind"
TARGET = ROOT / "artifacts/node/115/hl-node"


class EvmRpcBatch4Unwind115Test(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i11364-evm-rpc-batch4-unwind/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'measurements.json', 'offline.log', 'unwind.py'])
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PKT / name).read_bytes()).hexdigest(), digest, name)

    def test_measurements(self):
        rows = json.loads((PKT / "measurements.json").read_text())["functions"]
        self.assertEqual(len(rows), 32)
        for r in rows:
            self.assertTrue(r["fde"]["normalized_equal"], r["start"])
            self.assertTrue(r["cie"]["normalized_equal"], r["start"])
            self.assertTrue(r["lsda"]["raw_equal"], r["start"])
            self.assertEqual(r["lsda"]["relocations"], 0)
        self.assertEqual(sum(r["lsda"]["size"] for r in rows), 1208)

    @unittest.skipUnless(TARGET.is_file() and TARGET.stat().st_size > 1 << 20 and shutil.which("cargo"),
                         "node #115 binary or cargo not present")
    def test_rebuild(self):
        run = subprocess.run([sys.executable, "-B", str(PKT / "unwind.py")], cwd=ROOT,
                             capture_output=True, text=True, check=True)
        self.assertIn(run.stdout, (PKT / "offline.log").read_text())
        self.assertNotIn("ACCEPTED", run.stdout)
        self.assertIn("LSDAs 32 raw equal 32 bytes 1208", run.stdout)


if __name__ == "__main__":
    unittest.main()
