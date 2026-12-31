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
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3922-evm-rpc-harness-data/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'compiled.bin', 'data.py', 'offline.log', 'records.json'])
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PKT / name).read_bytes()).hexdigest(), digest, name)

    @unittest.skipUnless(TARGET.is_file() and TARGET.stat().st_size > 1 << 20, "node #115 binary not present")
    def test_recheck_and_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PKT / "data.py"), "--check"], cwd=ROOT,
                             capture_output=True, text=True, check=True)
        self.assertIn(run.stdout, (PKT / "offline.log").read_text())
        self.assertIn("rechecked objects, bytes 127 2677", run.stdout)
        self.assertIn("every object one byte later is rejected", run.stdout)

    def test_windows_are_the_records(self):
        records = json.loads((PKT / "records.json").read_text())["records"]
        index = json.loads((ROOT / "research/data-windows.json").read_text())
        windows = []
        for path in SHARDS:
            self.assertIn(path, index["shards"])
            windows += json.loads((ROOT / path).read_text())["data_windows"]
        by = dict((w["address"], w) for w in windows)
        self.assertEqual(len(by), len(windows))
        self.assertLessEqual(set(by), {int(r["va"], 16) for r in records})
        others = [(w["address"], w["size"]) for path in index["shards"] if path not in SHARDS
                  for w in json.loads((ROOT / path).read_text()).get("data_windows", [])]
        for i, r in enumerate(records):
            w = by.get(int(r["va"], 16))
            if w is None:  # another packet registered the same extent first
                self.assertEqual(others.count((int(r["va"], 16), r["size"])), 1, r["va"])
                continue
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
