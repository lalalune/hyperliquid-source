"""Controls for the h2 DynStreams::send_reset comparison of part vendored-crates-13 (issue 11389)."""
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-part-vendored-crates-13-h2-send-reset"


class H2SendResetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = runpy.run_path(str(PACKET / "census.py"))
        cls.doc = json.loads((PACKET / "census.json").read_text())
        cls.body = (PACKET / "bodies.bin").read_bytes()
        cls.target = cls.m["target"]()

    def test_committed_records_reproduce(self):
        self.m["main"]([])
        self.assertEqual([r["start"] for r in self.doc["records"]], [0x170C820, 0x24939B0, 0x2493F70])
        self.assertEqual(len(self.body), 1463)
        for r in self.doc["records"]:
            self.assertEqual(r["end"] - r["start"], 1463)
            self.assertEqual(len(r["relocations"]), 50)
            self.assertEqual(r["comparison"]["non_relocation_difference_offsets"], [])

    def test_changed_literal_byte_is_rejected(self):
        r = self.doc["records"][0]
        masked = set()
        for f in r["relocations"]:
            masked.update(range(f["offset"], f["offset"] + 4))
        body = bytearray(self.body)
        body[next(i for i in range(len(body)) if i not in masked)] ^= 1
        with self.assertRaises(ValueError):
            self.m["record"](r["start"], bytes(body), r["relocations"], self.target[r["start"]])

    def test_dropped_relocation_is_rejected(self):
        r = self.doc["records"][1]
        rels = sorted(r["relocations"], key=lambda f: f["offset"])
        changed = [f for f in rels if self.body[f["offset"]:f["offset"] + 4] != self.target[r["start"]][f["offset"]:f["offset"] + 4]]
        self.assertTrue(changed)
        with self.assertRaises(ValueError):
            self.m["record"](r["start"], self.body, [f for f in rels if f is not changed[0]], self.target[r["start"]])


if __name__ == "__main__":
    unittest.main()
