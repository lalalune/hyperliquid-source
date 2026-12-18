"""Controls for the #115 FxHashMap lock-map rehash closure comparison (issue #11390)."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-fx-lock-rehash"


class FxLockRehashTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("fx_lock_rehash", PACKET / "census.py")
        cls.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.m)
        cls.doc = json.loads((PACKET / "census.json").read_bytes())
        cls.blob = (PACKET / "bodies.bin").read_bytes()

    def test_records(self):
        self.assertEqual(self.m.verify(self.doc, self.blob), dict(fdes=1, bytes=399, raw_equal_bytes=399))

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
        for edit in (lambda r: r.update(end=r["end"] - 1), lambda r: r["relocations"].append(dict(offset=0, width=4, kind=2, addend=-4)), lambda r: r.update(symbol="other")):
            doc = copy.deepcopy(self.doc)
            edit(doc["records"][0])
            with self.assertRaises(ValueError):
                self.m.verify(doc, self.blob)

    def test_address_must_be_taken_by_reserve_rehash(self):
        keep = self.m.TAKEN_AT
        self.m.TAKEN_AT = keep + 1
        try:
            with self.assertRaisesRegex(ValueError, "address taken"):
                self.m.verify(self.doc, self.blob)
        finally:
            self.m.TAKEN_AT = keep

    def test_registry_rows(self):
        live = dict((w["id"], w) for w in self.m.join.load_registry(ROOT)["windows"])
        rows = [w for w in self.m.windows(self.doc) if w["id"] in live]
        self.assertGreater(len(rows), 0)
        for w in rows:
            self.assertEqual(live[w["id"]], w)


if __name__ == "__main__":
    unittest.main()
