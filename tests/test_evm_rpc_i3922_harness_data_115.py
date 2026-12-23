import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-011-i3922-evm-rpc-harness-data"
TARGET = ROOT / "artifacts/node/115/hl-node"
SHARDS = ["research/data-windows/fp-evm-rpc-harness-data.json",
          "research/data-windows/dep-evm-rpc-harness-data.json"]


class EvmRpcHarnessData115Test(unittest.TestCase):
    def test_manifest(self):
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PKT / name).read_bytes()).hexdigest(), digest, name)

    @unittest.skipUnless(TARGET.is_file() and TARGET.stat().st_size > 1 << 20, "node #115 binary not present")
    def test_recheck_and_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PKT / "data.py"), "--check"], cwd=ROOT,
                             capture_output=True, text=True, check=True)
        self.assertIn(run.stdout, (PKT / "offline.log").read_text())
        self.assertIn("rechecked objects, bytes 101 2145", run.stdout)
        self.assertIn("every object one byte later is rejected", run.stdout)

    def test_windows_are_the_records(self):
        records = json.loads((PKT / "records.json").read_text())["records"]
        index = json.loads((ROOT / "research/data-windows.json").read_text())
        windows = []
        for path in SHARDS:
            self.assertIn(path, index["shards"])
            windows += json.loads((ROOT / path).read_text())["data_windows"]
        self.assertEqual(len(windows), len(records))
        by = dict((w["address"], w) for w in windows)
        for i, r in enumerate(records):
            w = by[int(r["va"], 16)]
            self.assertEqual((w["size"], w["section"], w["component"], w.get("dependency")),
                             (r["size"], r["section"], r["component"], r["dependency"]))
            if r["relocations"]:
                self.assertEqual(w["relocations"]["pointer"], ["records", i, "relocations"])
            else:
                self.assertIsNone(w["relocations"])
        for name in ("compiled.bin", "records.json"):
            path = "research/work-items/RE-011-i3922-evm-rpc-harness-data/" + name
            self.assertEqual(index["evidence_sha256"][path],
                             hashlib.sha256((ROOT / path).read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()
