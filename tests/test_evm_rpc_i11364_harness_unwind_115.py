import hashlib
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-001-i11364-evm-rpc-harness-unwind"
TARGET = ROOT / "artifacts/node/115/hl-node"


class EvmRpcHarnessUnwind115Test(unittest.TestCase):
    def test_manifest(self):
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PKT / name).read_bytes()).hexdigest(), digest, name)

    def test_measurements(self):
        rows = json.loads((PKT / "measurements.json").read_text())["packets"]["RE-011-i3922-evm-rpc-server-macro"]
        self.assertEqual(len(rows), 110)
        self.assertEqual(sum(r["fde"]["normalized_equal"] for r in rows), 102)
        padded = [r for r in rows if not r["fde"]["normalized_equal"]]
        self.assertTrue(all(r["fde_padding"]["equal"] for r in padded))
        self.assertTrue(all(r["cie"]["normalized_equal"] for r in rows))
        lsdas = [r for r in rows if r["lsda"]]
        self.assertEqual(len(lsdas), 64)
        self.assertEqual([r["start"] for r in lsdas if not r["lsda"]["raw_equal"]], ["0x2a315b0"])

    @unittest.skipUnless(TARGET.is_file() and TARGET.stat().st_size > 1 << 20 and shutil.which("cargo"),
                         "node #115 binary or cargo not present")
    def test_rebuild(self):
        run = subprocess.run([sys.executable, "-B", str(PKT / "unwind_all.py")], cwd=ROOT,
                             capture_output=True, text=True, check=True)
        self.assertIn(run.stdout, (PKT / "offline.log").read_text())
        self.assertIn("LSDAs 64 raw equal 63 bytes 3452", run.stdout)


if __name__ == "__main__":
    unittest.main()
