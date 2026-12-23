"""Controls for the #115 rmp-serde any_num bodies of the private quantity visitors (issue #11389)."""
import copy
from hashlib import sha256
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-p15-priv-qty-any-num"


class PrivQtyAnyNumTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = runpy.run_path(str(PACKET / "census.py"))
        cls.image = cls.m["Image"]()
        cls.doc = json.loads((PACKET / "census.json").read_bytes())
        cls.blob = (PACKET / "bodies.bin").read_bytes()

    def rejects(self, doc, blob=None):
        with self.assertRaises(ValueError):
            self.m["measure"](self.image, doc, self.blob if blob is None else blob)

    def edited(self, edit, row=0):
        doc = copy.deepcopy(self.doc)
        edit(doc["records"][row])
        return doc

    def test_stored_records(self):
        self.assertEqual(self.m["measure"](self.image, self.doc, self.blob), self.doc["totals"])

    def test_fifteen_bodies_three_shapes(self):
        sizes = sorted(r["end"] - r["start"] for r in self.doc["records"])
        self.assertEqual(sizes, [703] * 4 + [760] * 8 + [896] * 3)
        self.assertEqual(self.doc["totals"]["shapes"], 3)

    def test_changed_instruction(self):
        row = self.doc["records"][0]
        masked = {f["offset"] + i for f in row["relocations"] for i in range(4)}
        literal = next(i for i in range(row["end"] - row["start"]) if i not in masked)
        blob = bytearray(self.blob)
        blob[row["source_offset"] + literal] ^= 1
        doc = copy.deepcopy(self.doc)
        doc["bodies_sha256"] = sha256(blob).hexdigest()
        for r in doc["records"]:
            r["source_body_sha256"] = sha256(blob[r["source_offset"]:r["source_offset"] + r["end"] - r["start"]]).hexdigest()
        self.rejects(doc, bytes(blob))

    def test_changed_extent_mask_or_count(self):
        for edit in (lambda r: r.update(end=r["end"] - 1), lambda r: r["relocations"].pop(),
                     lambda r: r["relocations"][0].update(offset=r["relocations"][0]["offset"] + 1),
                     lambda r: r.update(raw_equal_bytes=r["raw_equal_bytes"] + 1)):
            self.rejects(self.edited(edit))

    def test_helper_type_is_checked(self):
        self.rejects(self.edited(lambda r: r.update(helper_types=["NotPriv"])))
        row = next(i for i, r in enumerate(self.doc["records"]) if r["helper_types"] == ["NtlPriv"])
        self.rejects(self.edited(lambda r: r.update(symbol=r["symbol"].replace("7NtlPriv", "7WeiPriv")), row))

    def test_target_templates(self):
        names = {self.m["template"](self.image, a) for a in (0x41fb020, 0x41fcff0, 0x3bd0030, 0x3bd0120, 0x3bd08a0)}
        self.assertEqual(names, {"NtlPriv", "NtliPriv", "PxPriv"})

    def test_only_any_num_is_credited(self):
        owner = self.m["owner"]
        self.assertIsNone(owner("_ZN9rmp_serde6decode7any_num17h0E"))
        self.assertIsNone(owner("main"))
        self.rejects(self.edited(lambda r: r.update(symbol="main")))

    def test_registered_rows(self):
        shard = json.loads(self.m["SHARD"].read_bytes())["windows"]
        expected = {w["id"]: w for w in self.m["windows"](self.doc, self.image)}
        self.assertGreater(len(shard), 0)
        for w in shard:
            self.assertEqual(w, expected[w["id"]])


if __name__ == "__main__":
    unittest.main()
