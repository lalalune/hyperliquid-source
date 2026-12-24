import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-p05-firewall-from-trait"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FirewallFromTraitTests(unittest.TestCase):
    def test_verify(self):
        census = load("p05_fwtrait_census", PACKET / "census.py")
        doc = census.base.verify(None)
        self.assertEqual([(w["start"], w["end"]) for w in doc["windows"]], [(0x1d743e0, 0x1d7471b)])
        self.assertEqual(doc["raw_equal_bytes"], 780)

    def test_shard(self):
        shard = json.loads((ROOT / "research/byte-windows/vendored-p05-fwtrait.json").read_text())
        (w,) = shard["windows"]
        self.assertEqual((w["start"], w["end"], w["component"], w["dependency"]), (0x1d743e0, 0x1d7471b, "foundation", "vendored-crates"))
        self.assertIn("from_trait", w["label"])
        self.assertIn("FirewallIps", w["label"])
        index = json.loads((ROOT / "research/byte-windows.json").read_text())
        self.assertIn("research/byte-windows/vendored-p05-fwtrait.json", index["shards"])

    def test_log_records_controls(self):
        log = (PACKET / "offline.log").read_text()
        self.assertIn("verified 1 windows 827 bytes 780 raw-equal", log)
        for size in ("827 bytes", "1862 bytes"):
            self.assertIn(size, log)


if __name__ == "__main__":
    unittest.main()
