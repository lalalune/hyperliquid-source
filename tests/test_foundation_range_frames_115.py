"""Node #115 controls for complete map ranges, splits, caller sites and data."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/"research/work-items/RE-002-i11364-unwind-sweep-foundation-ranges"
probe = runpy.run_path(str(PACKET/"replay.py"))


class RangeFrames(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = probe["uc"].load_target()
        cls.saved = json.loads((PACKET/"records.json").read_bytes())
        cls.specs = probe["plan"]()
        cls.md = probe["capstone"].Cs(probe["capstone"].CS_ARCH_X86, probe["capstone"].CS_MODE_64)

    def setUp(self):
        self.doc = deepcopy(self.saved)
        self.rows = {r["start"]: r for r in self.doc["rows"]}

    def compare(self):
        return probe["compare"](self.doc, self.image)

    def test_complete_ledger(self):
        results, ledger = self.compare()
        self.assertEqual(results, json.loads((PACKET/"placements.json").read_bytes()))
        self.assertEqual(ledger, (PACKET/"results.tsv").read_text())
        self.assertEqual(len(results), 16)
        self.assertEqual(sum(x["calls"] for x in results.values()), 24)
        self.assertEqual(sum(x["fields"] for x in results.values()), 240)
        self.assertEqual(sum(n for n, *_ in self.specs.values()), 16299)
        for a, (n, *_) in self.specs.items():
            self.assertEqual(results[hex(a)]["placed_sha256"], sha256(self.image.body(a, n)).hexdigest())

    def test_reused_symbols_have_distinct_placements(self):
        for addresses in ((0x2DBDA10, 0x4DCE210), (0x2DD20C0, 0x4DE50A0),
                          (0x2DD1180, 0x2DD1680, 0x4DE4560, 0x4DE55D0)):
            self.assertEqual(len({self.rows[a]["body"] for a in addresses}), 1)
            self.assertEqual(len({self.image.body(a, self.specs[a][0]) for a in addresses}), len(addresses))
            for a in addresses[1:]:
                with self.subTest(a=hex(a)), self.assertRaisesRegex(ValueError, "placed code"):
                    probe["place"](self.rows[a], self.specs[addresses[0]], self.image, self.md)

    def test_distinct_history_rows(self):
        stake, jailed = (self.rows[a] for a in (0x4DCE480, 0x4DCE7B0))
        self.assertEqual(stake["frame"], jailed["frame"])
        left, right = bytes.fromhex(stake["body"]), bytes.fromhex(jailed["body"])
        self.assertEqual(sum(x != y for x, y in zip(left, right, strict=True)), 3)
        jailed["body"] = stake["body"]
        with self.assertRaisesRegex(ValueError, "code differs"):
            self.compare()

    def test_shifted_caller(self):
        specs = deepcopy(self.specs)
        specs[0x4DE4A60][2][0][1] += 1
        with self.assertRaisesRegex(ValueError, "direct caller"):
            probe["callers"](self.image, specs, self.md)

    def test_reference_corruption(self):
        for field, i, bad in (("addends", 1, 0), ("names", 1, "wrong"), ("relocations", 0, [64, 9])):
            row = deepcopy(self.rows[0x2DBDA10])
            row[field][i] = bad
            with self.subTest(field=field), self.assertRaises(ValueError):
                probe["place"](row, self.specs[row["start"]], self.image, self.md)

    def test_location_and_path(self):
        for idx in (0, 1):
            row = deepcopy(self.rows[0x4DE4A60])
            value = bytearray.fromhex(row["data"][1][idx])
            value[-2] ^= 1
            row["data"][1][idx] = value.hex()
            with self.subTest(idx=idx), self.assertRaisesRegex(ValueError, "linked"):
                probe["place"](row, self.specs[row["start"]], self.image, self.md)

    def test_excess_padding_with_valid_digest(self):
        earlier = self.doc["controls"][0]
        row = self.rows[earlier["start"]]
        row["frame"] = earlier["frame"]
        row["record"] = earlier["record"]
        with self.assertRaisesRegex(ValueError, "frame differs"):
            self.compare()

    def test_negative_control_cannot_be_replaced(self):
        earlier = self.doc["controls"][0]
        row = self.rows[earlier["start"]]
        earlier.update(frame=row["frame"], record=row["record"])
        with self.assertRaisesRegex(ValueError, "control CFA"):
            self.compare()

    def test_digest_and_extent(self):
        self.doc["target_sha256"] = "0"*64
        with self.assertRaisesRegex(ValueError, "target digest"):
            self.compare()
        self.doc["target_sha256"] = self.saved["target_sha256"]
        self.rows[0x2DD0650]["body"] += "00"
        with self.assertRaisesRegex(ValueError, "extent"):
            self.compare()


if __name__ == "__main__":
    unittest.main()
