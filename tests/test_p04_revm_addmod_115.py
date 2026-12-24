"""Checks for packet RE-002-i11389-p04-revm-addmod-c (revm ADDMOD same-extent near miss, issue 11389)."""
import copy
import hashlib
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11389-p04-revm-addmod-c"
SHARD = ROOT / "research/byte-windows/dep-vendored-crates-p04-revm-addmod.json"


class AddmodTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = runpy.run_path(str(PACKET / "compare.py"), run_name="addmod_test")
        cls.image = cls.m["LAZY"]["Image"]()
        cls.doc = json.loads((PACKET / "records.json").read_text())
        cls.blob = (PACKET / "bodies.bin").read_bytes()

    def rejects(self, doc, blob=None):
        with self.assertRaises(ValueError):
            self.m["check"](doc, self.blob if blob is None else blob, self.image)

    def test_record(self):
        got = self.m["check"](self.doc, self.blob, self.image)
        self.assertEqual((got["raw_equal_bytes"], got["masked_bytes"], len(got["differing_unmasked_offsets"])), (401, 8, 20))
        row = self.doc["records"][0]
        self.assertEqual((row["start"], row["end"], row["opcode"], row["table"]), (0x546b020, 0x546b1cd, 8, "649eea0"))
        names = [f["symbol"] for f in row["relocations"]]
        self.assertEqual(len(names), 2)
        self.assertIn("div_rem_by_ref", names[0])
        self.assertIn("div_rem_bits_plus_one", names[1])

    def test_shard_label_is_honest(self):
        rows = json.loads(SHARD.read_text())["windows"]
        self.assertEqual(len(rows), 1)
        w, r = rows[0], self.doc["records"][0]
        self.assertIn("unmatched same-extent candidate", w["label"])
        self.assertEqual((w["start"], w["end"], w["source"]["body_sha256"], w["target_body_sha256"]),
                         (r["start"], r["end"], r["source_body_sha256"], r["target_body_sha256"]))
        self.assertEqual(w["dependency"], "vendored-crates")

    def test_changed_byte(self):
        row = self.doc["records"][0]
        skip = {f["offset"] + i for f in row["relocations"] for i in range(4)} | set(row["differing_unmasked_offsets"])
        blob = bytearray(self.blob)
        blob[next(i for i in range(len(blob)) if i not in skip)] ^= 1
        doc = copy.deepcopy(self.doc)
        doc["bodies_sha256"] = hashlib.sha256(blob).hexdigest()
        doc["records"][0]["source_body_sha256"] = doc["bodies_sha256"]
        self.rejects(doc, bytes(blob))

    def test_changed_counts_extent_or_mask(self):
        for edit in (lambda r: r.update(end=r["end"] - 1), lambda r: r["relocations"].pop(),
                     lambda r: r.update(raw_equal_bytes=r["raw_equal_bytes"] + 1),
                     lambda r: r["differing_unmasked_offsets"].pop(), lambda r: r.update(start=0x546a690)):
            doc = copy.deepcopy(self.doc)
            edit(doc["records"][0])
            self.rejects(doc)


if __name__ == "__main__":
    unittest.main()
