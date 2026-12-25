import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry
from replaced_rows import ReplacedRows

PACKET = ROOT / "research/work-items/RE-002-i11389-p20-genesis-intoiter"
spec = importlib.util.spec_from_file_location("genesis_intoiter_p20", PACKET / "census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)


class P20GenesisIntoIterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = census.Image()
        cls.blob = (PACKET / "bodies.bin").read_bytes()
        cls.doc = json.loads((PACKET / "records.json").read_text())

    def test_population(self):
        self.assertEqual(census.check(self.image, self.blob, self.doc), (2, 381, 340, 5, 0))
        shard = json.loads((ROOT / census.SHARD).read_text())
        expected = census.windows(self.doc)
        self.assertEqual(len(shard["windows"]), len(expected["windows"]))
        # A later packet may own a window with a better body. It keeps this row.
        rows = ReplacedRows(ROOT, load_registry(ROOT))
        shard["windows"] = [rows.pinned(w, old.__eq__) for w, old in zip(shard["windows"], expected["windows"])]
        self.assertEqual(shard, expected)
        self.assertEqual([w["start"] for w in shard["windows"]], [0x5BD5080])
        self.assertEqual(self.doc["rejected_same_length_bodies"], 1)

    def test_stride_is_184(self):
        code = self.image.read(0x5BD5080, 0x5BD5192)
        self.assertEqual(code.count(bytes.fromhex("4981c6b8000000")), 2)
        self.assertEqual(code.count(bytes.fromhex("4869f0b8000000")), 2)

    def test_element_drop_is_evidence_only(self):
        record = next(r for r in self.doc["records"] if r["start"] == 0x5BD4DC0)
        self.assertEqual(record["already_registered"], "node115-p08-small-drops-5bd4dc0")
        self.assertEqual(record["end"], 0x5BD4E2B)

    def test_tamper_is_rejected(self):
        bad = bytearray(self.blob)
        bad[-1] ^= 1
        with self.assertRaises(SystemExit):
            census.check(self.image, bytes(bad), self.doc)


if __name__ == "__main__":
    unittest.main()
