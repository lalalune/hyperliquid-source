import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-p05-core-writer-set-json"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class CoreWriterSetTests(unittest.TestCase):
    def test_verify(self):
        census = load("p05_cwset_census", PACKET / "census.py")
        doc = census.base.verify(None)
        self.assertEqual([(w["start"], w["end"]) for w in doc["windows"]], [(0x1e35d50, 0x1e363bb)])
        self.assertEqual(doc["raw_equal_bytes"], 1454)

    def test_shard(self):
        shard = json.loads((ROOT / "research/byte-windows/vendored-p05-cwset.json").read_text())
        (w,) = shard["windows"]
        self.assertEqual((w["start"], w["end"], w["component"], w["dependency"]), (0x1e35d50, 0x1e363bb, "foundation", "vendored-crates"))
        self.assertIn("deserialize_seq", w["label"])
        self.assertIn("BTreeSet", w["label"])
        index = json.loads((ROOT / "research/byte-windows.json").read_text())
        self.assertIn("research/byte-windows/vendored-p05-cwset.json", index["shards"])

    def test_log_records_controls(self):
        log = (PACKET / "offline.log").read_text()
        self.assertIn("verified 1 windows 1643 bytes 1454 raw-equal", log)
        for size in ("1643 bytes", "1450 bytes", "1617 bytes"):
            self.assertIn(size, log)


if __name__ == "__main__":
    unittest.main()
