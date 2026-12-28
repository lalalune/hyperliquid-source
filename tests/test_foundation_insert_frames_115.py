"""Node #115 controls for complete map insertions, caller sites and data."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/"research/work-items/RE-002-i11364-unwind-sweep-foundation-inserts"
probe = runpy.run_path(str(PACKET/"replay.py"))


class InsertFrames(unittest.TestCase):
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
        helpers = results.pop("tagged_helpers")
        self.assertEqual(len(results), 18)
        self.assertEqual(sum(x["calls"] for x in results.values()), 29)
        self.assertEqual(sum(x["fields"] for x in results.values()), 342)
        self.assertEqual(sum(n for n, *_ in self.specs.values()), 23977)
        self.assertEqual(sum(len(bytes.fromhex(r["frame"]["lsda"])) for r in self.rows.values()), 1009)
        for a, (n, *_) in self.specs.items():
            self.assertEqual(results[hex(a)]["placed_sha256"], sha256(self.image.body(a, n)).hexdigest())
        self.assertEqual([len(v["differences"]) for v in helpers.values()], [45, 22, 20, 26])
        self.assertEqual([sum(x != y for x, y in v["references"].values()) for v in helpers.values()],
                         [0, 3, 1, 0])

    def test_tagged_copies_cannot_swap(self):
        a, b = 0x2DC7250, 0x2DC7690
        self.assertEqual(self.rows[a], dict(self.rows[b], start=a))
        for i, (left, right) in enumerate(zip(self.specs[a][3], self.specs[b][3], strict=True)):
            if left != right:
                spec = deepcopy(self.specs[a])
                spec[3][i] = right
                with self.subTest(dest=hex(right)), self.assertRaisesRegex(ValueError, "placed code"):
                    probe["place"](self.rows[a], spec, self.image, self.md)

    def test_second_level_destination(self):
        specs = deepcopy(self.specs)
        specs[0x2DC7690][3][0] = specs[0x2DC7250][3][0]
        with self.assertRaisesRegex(ValueError, "tagged call offsets"):
            probe["tagged"](self.image, self.rows, specs)

    def test_payload_inlining(self):
        accepted = self.rows[0x4DCED40]
        control, = [r for r in self.doc["controls"] if r["start"] == accepted["start"]]
        self.assertEqual(accepted["symbol"], "add")
        self.assertIn("6insert", control["symbol"])
        self.assertEqual(accepted["body"], control["body"])
        self.assertEqual(accepted["frame"]["cfa"]+"00000000", control["frame"]["cfa"])

    def test_shifted_caller(self):
        specs = deepcopy(self.specs)
        specs[0x3CE3400][2][1][1] -= 1
        with self.assertRaisesRegex(ValueError, "caller destination"):
            probe["callers"](self.image, specs, self.md)

    def test_relocation_addend(self):
        row = self.rows[0x4DDB030]
        row["addends"][0] += 1
        with self.assertRaisesRegex(ValueError, "field boundary"):
            probe["place"](row, self.specs[row["start"]], self.image, self.md)

    def test_two_bounds_locations(self):
        row = self.rows[0x4DBE910]
        first, second = [c for c in row["data"] if len(c) == 2]
        self.assertEqual(first[1], second[1])
        self.assertNotEqual(first[0], second[0])
        first[0] = second[0]
        with self.assertRaisesRegex(ValueError, "compiler location"):
            probe["place"](row, self.specs[row["start"]], self.image, self.md)

    def test_exception_table_with_fresh_digest(self):
        row = self.rows[0x3CE37D0]
        lsda = bytearray.fromhex(row["frame"]["lsda"])
        lsda[-1] ^= 1
        row["frame"]["lsda"] = lsda.hex()
        shared = probe["shared"]
        row["record"] = shared["ledger"].frame_digest(shared["decode"](row["frame"]))
        with self.assertRaisesRegex(ValueError, "frame differs"):
            self.compare()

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
        self.rows[0x2DC6610]["body"] += "00"
        with self.assertRaisesRegex(ValueError, "extent"):
            self.compare()


if __name__ == "__main__":
    unittest.main()
