import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-p05-pending-removals-set"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class PendingRemovalsSetTests(unittest.TestCase):
    def test_verify(self):
        census = load("p05_prset_census", PACKET / "census.py")
        doc = census.base.verify(None)
        self.assertEqual([(w["start"], w["end"]) for w in doc["windows"]], [(0x1e3c060, 0x1e3c722)])
        self.assertEqual(doc["raw_equal_bytes"], 1545)

    def test_shard(self):
        shard = json.loads((ROOT / "research/byte-windows/vendored-p05-prset.json").read_text())
        (w,) = shard["windows"]
        self.assertEqual((w["start"], w["end"], w["component"], w["dependency"]), (0x1e3c060, 0x1e3c722, "foundation", "vendored-crates"))
        self.assertIn("deserialize_seq", w["label"])
        self.assertIn("BTreeSet", w["label"])
        index = json.loads((ROOT / "research/byte-windows.json").read_text())
        self.assertIn("research/byte-windows/vendored-p05-prset.json", index["shards"])

    def test_log_records_controls(self):
        log = (PACKET / "offline.log").read_text()
        self.assertIn("verified 1 windows 1730 bytes 1545 raw-equal", log)
        for size in ("1730 bytes", "2070 bytes", "1704 bytes"):
            self.assertIn(size, log)


if __name__ == "__main__":
    unittest.main()
