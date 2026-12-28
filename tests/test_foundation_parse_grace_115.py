"""#115 caller and object controls for address, decimal date and startup time."""
from copy import deepcopy
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock

HERE = Path(__file__).resolve().parents[1]/"research/work-items/RE-002-i11364-unwind-sweep-foundation-parse-grace"
probe = runpy.run_path(str(HERE/"replay.py"))


class ParseGrace(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = probe["uc"].load_target()
        cls.saved = json.loads((HERE/"records.json").read_bytes())

    def change(self, address, offset):
        def body(a, n):
            code = bytearray(self.image.body(a, n))
            if a == address:
                code[offset] ^= 1
            return bytes(code)
        return Mock(wraps=self.image, body=body, data=self.image.data, slots=self.image.slots)

    def test_complete(self):
        ledger, sites = probe["compare"](self.saved, self.image)
        self.assertEqual(ledger, (HERE/"results.tsv").read_text())
        self.assertEqual(sites, json.loads((HERE/"branches.json").read_bytes()))
        self.assertEqual(len(sites), 21)
        self.assertEqual(len({v[0] for v in sites.values()}), 16)
        self.assertEqual(sum(len(r["relocations"]) for r in self.saved["rows"]), 32)

    def test_separate_builds(self):
        for i in (0, 1):
            doc = deepcopy(self.saved)
            doc["rows"][i] = doc["controls"][i]
            with self.subTest(i=i), self.assertRaisesRegex(ValueError, "frame differs"):
                probe["compare"](doc, self.image)

    def test_adjacent_slots(self):
        for slot, dest in [(0x64E0B80, 0x150D640), (0x64E0B88, 0x150D330), (0x64E0AA0, 0x1506A30)]:
            image = Mock(wraps=self.image, data=self.image.data, slots={**self.image.slots, slot: hex(dest)})
            with self.subTest(slot=slot), self.assertRaisesRegex(ValueError, "caller slot"):
                probe["context"](image)

    def test_date_error_branch(self):
        with self.assertRaisesRegex(ValueError, "date branch"):
            probe["context"](self.change(0x4491D50, 0x483))

    def test_address_error_tag(self):
        with self.assertRaisesRegex(ValueError, "address tags"):
            probe["context"](self.change(0x150D640, 0x2EB))

    def test_word_displacement(self):
        # Alter the fourth displacement byte of the word comparison.
        image = self.change(0x150D640, 0x102)
        image.fdes = self.image.fdes
        with self.assertRaisesRegex(ValueError, "linked operand"):
            probe["compare"](self.saved, image)

    def test_grace_return_and_order(self):
        for a, offset, error in [(0x150B310, 0x109, "startup early return"),
                                 (0x1547310, 0x153, "strict time order"),
                                 (0x1547310, 0x15E, "strict time order"),
                                 (0x1547310, 0x169, "strict time order")]:
            with self.subTest(a=a, offset=offset), self.assertRaisesRegex(ValueError, error):
                probe["context"](self.change(a, offset))

    def test_static_offsets(self):
        for i in (1, 2, 3, 8, 9, 10, 11, 12):
            doc = deepcopy(self.saved)
            doc["rows"][2]["addends"][i] += 4
            with self.subTest(i=i), self.assertRaisesRegex(ValueError, "object addend"):
                probe["compare"](doc, self.image)


if __name__ == "__main__":
    unittest.main()
