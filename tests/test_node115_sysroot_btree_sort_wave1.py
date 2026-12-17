from pathlib import Path
import json
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / "research/work-items/RE-002-node115-sysroot-btree-sort-wave1"
SHARD = ROOT / "research/byte-windows/dep-sysroot-btree-sort-w1.json"


class SysrootBtreeSortWave1Test(unittest.TestCase):
    def test_census_and_negative_controls(self):
        mod = runpy.run_path(str(WORK / "census.py"))
        doc = json.loads((WORK / "census.json").read_bytes())
        blob = (WORK / "bodies.bin").read_bytes()
        totals = mod["verify"](doc, blob)
        self.assertGreaterEqual(totals["fdes"], 40)
        self.assertGreaterEqual(totals["bytes"], 14000)
        self.assertEqual(mod["self_test"](doc, blob), 5)

    def test_zero_registry_lockfile_and_shard_sync(self):
        lock_text = (WORK / "Cargo.lock").read_text()
        self.assertNotIn("registry+", lock_text)
        self.assertNotIn("git+", lock_text)
        doc = json.loads((WORK / "census.json").read_bytes())
        shard = json.loads(SHARD.read_bytes())
        self.assertEqual(len(shard["windows"]), len(doc["records"]))
        reg = json.loads((ROOT / "research/byte-windows.json").read_bytes())
        self.assertIn("research/byte-windows/dep-sysroot-btree-sort-w1.json", reg["shards"])


if __name__ == "__main__":
    unittest.main()
