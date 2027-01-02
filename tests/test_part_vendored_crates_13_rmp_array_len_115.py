"""Controls for the rmp write_array_len / MaybeUnknownLengthCompound::end comparison of part vendored-crates-13 (issue 11389)."""
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-part-vendored-crates-13-rmp-array-len"


class RmpArrayLenTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = runpy.run_path(str(PACKET / "census.py"))
        cls.doc = json.loads((PACKET / "census.json").read_text(encoding='utf-8'))
        cls.blob = (PACKET / "bodies.bin").read_bytes()
        cls.target = cls.m["target"]()
        cls.funcs = cls.m["FUNCS"]

    def body(self, r):
        return self.blob[r["source_offset"]:r["source_offset"] + r["end"] - r["start"]]

    def test_committed_records_reproduce(self):
        self.m["main"]([])
        self.assertEqual([(r["start"], r["end"] - r["start"]) for r in self.doc["records"]],
                         [(0x159A520, 447), (0x159F130, 718), (0x159F400, 288)])
        self.assertEqual(len(self.blob), 1453)
        for r in self.doc["records"]:
            self.assertEqual(r["comparison"]["non_relocation_difference_offsets"], [])

    def test_callee_destinations(self):
        end, big, small = self.doc["records"]
        self.assertEqual(end["target_destinations"][0], "0x159f130")
        self.assertIn("write_array_len", end["relocations"][0]["symbol"])
        self.assertEqual(big["target_destinations"][0], "0x159fc50")
        self.assertEqual(small["target_destinations"][0], "0x159fc50")

    def test_changed_literal_byte_is_rejected(self):
        f, r = self.funcs[2], self.doc["records"][2]
        masked = set()
        for x in r["relocations"]:
            masked.update(range(x["offset"], x["offset"] + 4))
        body = bytearray(self.body(r))
        body[next(i for i in range(len(body)) if i not in masked)] ^= 1
        with self.assertRaises(ValueError):
            self.m["record"](f, r["source_offset"], bytes(body), r["symbol"], r["relocations"], self.target[r["start"]])

    def test_dropped_relocation_is_rejected(self):
        f, r = self.funcs[1], self.doc["records"][1]
        body, tb = self.body(r), self.target[r["start"]]
        changed = [x for x in r["relocations"] if body[x["offset"]:x["offset"] + 4] != tb[x["offset"]:x["offset"] + 4]]
        self.assertTrue(changed)
        rels = [x for x in r["relocations"] if x is not changed[0]]
        with self.assertRaises(ValueError):
            self.m["record"](f, r["source_offset"], body, r["symbol"], rels, tb)


if __name__ == "__main__":
    unittest.main()
