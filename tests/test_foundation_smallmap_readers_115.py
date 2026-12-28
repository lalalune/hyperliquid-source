"""Negative controls for the five node #115 SmallMap reader placements."""
from copy import deepcopy
import json
from pathlib import Path
import runpy
import unittest

PACKET = Path(__file__).resolve().parents[1]/"research/work-items/RE-002-i11364-unwind-sweep-foundation-smallmap-readers"
probe = runpy.run_path(str(PACKET/"replay.py"))


class SmallMapReaders(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = probe["uc"].load_target()
        cls.doc = json.loads((PACKET/"records.json").read_bytes())

    def setUp(self):
        self.capture = deepcopy(self.doc)
        self.rows = {r["start"]: r for r in self.capture["rows"]}

    def rejects(self, error):
        with self.assertRaisesRegex(ValueError, error):
            probe["compare"](self.capture, self.image)

    def test_all_five(self):
        placed, ledger = probe["compare"](self.capture, self.image)
        self.assertEqual(placed, json.loads((PACKET/"placements.json").read_bytes()))
        self.assertEqual(ledger, (PACKET/"results.tsv").read_text())
        self.assertEqual(len(placed), 5)
        self.assertEqual(sum(len(v["destinations"]) for v in placed.values()), 89)

    def test_other_copy_and_each_wrong_operand(self):
        md = probe["cs"].Cs(probe["cs"].CS_ARCH_X86, probe["cs"].CS_MODE_64)
        md.detail = True
        for a, other in [(0x278AEB0, 0x27B79B0), (0x27B79B0, 0x278AEB0)]:
            mine, twin = [probe["context"](self.image, md, va) for va in (a, other)]
            for offsets in [(0x182,), (0x1D9,), (0x182, 0x1D9)]:
                wrong = {**mine, **{k: twin[k] for k in offsets}}
                with self.subTest(a=a, offsets=offsets), self.assertRaisesRegex(ValueError, "placed code"):
                    probe["place"](self.rows[a], wrong, self.image)

    def test_fde_extent(self):
        self.rows[0x27B7180]["fde"][1] -= 1
        self.rejects("object FDE")

    def test_cleanup_table_even_with_new_digest(self):
        row = self.rows[0x27A3A60]
        raw = bytearray.fromhex(row["frame"]["lsda"])
        raw[-1] ^= 1
        row["frame"]["lsda"] = raw.hex()
        shared = probe["shared"]
        row["record"] = shared["ledger"].frame_digest(shared["decode"](row["frame"]))
        self.rejects("frame differs")

    def test_json_location_line_597(self):
        desc = bytearray.fromhex(self.rows[0x27BE710]["data"][1][0])
        desc[16:20] = (597).to_bytes(4, "little")
        self.rows[0x27BE710]["data"][1][0] = desc.hex()
        self.rejects("line and column")

    def test_read_error_data(self):
        self.rows[0x27B7180]["data"][1][1] = b"failed to fill whole buffer!".hex()
        self.rejects("read error descriptor")

    def test_relocation_addend(self):
        self.rows[0x278AEB0]["addends"][0] = -3
        self.rejects("field")

    def test_first_and_last_bytes(self):
        for a, row in self.rows.items():
            original = row["body"]
            for i in (0, -1):
                raw = bytearray.fromhex(original)
                raw[i] ^= 1
                row["body"] = raw.hex()
                with self.subTest(a=a, i=i):
                    self.rejects("code differs|field bounds")
                row["body"] = original


if __name__ == "__main__":
    unittest.main()
