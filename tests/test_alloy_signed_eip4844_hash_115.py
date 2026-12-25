"""Controls for the #115 alloy-consensus Signed<TxEip4844>::hash initializer comparisons (tx_hash not inlined) (issue #11390)."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-alloy-signed-eip4844-hash"
sys.path.insert(0, str(ROOT / "tools"))
from packet_files import as_registered  # noqa: E402


class AlloySignedEip4844HashTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("alloy_signed_eip4844_hash", PACKET / "census.py")
        cls.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.m)
        cls.doc = json.loads((PACKET / "census.json").read_bytes())
        cls.blob = (PACKET / "bodies.bin").read_bytes()

    def test_records(self):
        self.assertEqual(self.m.verify(self.doc, self.blob), dict(fdes=8, bytes=616, raw_equal_bytes=530))

    def test_changed_code_symbol_extent_or_mask_is_rejected(self):
        for index, row in enumerate(self.doc["records"]):
            masked = set(f["offset"] + i for f in row["relocations"] for i in range(4))
            at = row["source_offset"] + next(i for i in range(row["end"] - row["start"]) if i not in masked)
            blob = bytearray(self.blob)
            blob[at] ^= 1
            doc = copy.deepcopy(self.doc)
            doc["bodies_sha256"] = hashlib.sha256(blob).hexdigest()
            size = row["end"] - row["start"]
            doc["records"][index]["source_body_sha256"] = hashlib.sha256(blob[row["source_offset"]:][:size]).hexdigest()
            with self.assertRaises(ValueError):
                self.m.verify(doc, bytes(blob))
        for edit in (lambda r: r.update(end=r["end"] - 1), lambda r: r["relocations"].pop(), lambda r: r.update(symbol="other")):
            doc = copy.deepcopy(self.doc)
            edit(doc["records"][0])
            with self.assertRaises(ValueError):
                self.m.verify(doc, self.blob)

    def test_registry_rows(self):
        live = dict((w["id"], w) for w in as_registered(self.m.join.load_registry(ROOT)["windows"], PACKET.name))
        rows = [w for w in self.m.windows(self.doc) if w["id"] in live]
        self.assertEqual(len(rows), 8)
        for w in rows:
            self.assertEqual(live[w["id"]], w)


if __name__ == "__main__":
    unittest.main()
