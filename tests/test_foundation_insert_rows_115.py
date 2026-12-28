"""#115 insertion layout, dispatch and unwind controls."""
from copy import deepcopy
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock

HERE = Path(__file__).resolve().parents[1]/"research/work-items/RE-002-i11364-unwind-sweep-foundation-insert-rows"
probe = runpy.run_path(str(HERE/"replay.py"))


class InsertRows(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = probe["uc"].load_target()
        cls.doc = json.loads((HERE/"records.json").read_bytes())

    def change(self, address, off):
        def body(a, n):
            data = bytearray(self.image.body(a, n))
            if a == address:
                data[off] ^= 1
            return bytes(data)
        return Mock(wraps=self.image, body=body, data=self.image.data)

    def test_four_insertions(self):
        ledger, pairs = probe["compare"](self.doc, self.image)
        self.assertEqual(ledger, (HERE/"results.tsv").read_text())
        self.assertEqual(pairs, json.loads((HERE/"pairs.json").read_bytes()))
        self.assertEqual([len(r["shifts"]) for r in pairs], [22, 3, 2, 0])
        self.assertEqual(pairs[2]["0x926b54"], pairs[2]["0x926b40"])
        self.assertEqual(sum(len(r["body"])//2 for r in self.doc["rows"]), 7565)
        self.assertEqual(sum(len(r["relocations"]) for r in self.doc["rows"]), 86)

    def test_field_offset(self):
        for case, off in enumerate((0x79E, 0xD5, 0x2BA)):
            args = probe["PAIRS"][case]
            with self.subTest(case=case), self.assertRaisesRegex(ValueError, "state layout"):
                probe["compare_pair"](self.change(args[1], off), *args)

    def test_other_helper(self):
        args = probe["PAIRS"][0]
        with self.assertRaisesRegex(ValueError, "pair destinations"):
            probe["compare_pair"](self.change(args[0], 0x5E9), *args)

    def test_each_table_entry(self):
        # Supply only the five relative words the decoder reads.
        for a, table in [(0x5551920, 0x926B54), (0x5551540, 0x926B40)]:
            pos = self.image._offset(".rodata", table)
            for i in range(5):
                raw = bytearray(self.image.data[pos:pos+20])
                raw[i*4] ^= 1
                image = Mock(wraps=self.image, data=raw, _offset=Mock(return_value=0))
                with self.subTest(table=table, i=i), self.assertRaisesRegex(ValueError, "switch entries"):
                    probe["dispatch"](image, a, table)

    def test_precompile_tag(self):
        with self.assertRaisesRegex(ValueError, "old value test"):
            probe["callers"](self.change(0x3BCA9B0, 0x3BCAC10-0x3BCA9B0+16))

    def test_cleanup_branch(self):
        with self.assertRaises(ValueError):
            probe["compare_pair"](self.image, 0x3D10F50, 0x44E3B70, 628, 0, {})
        with self.assertRaisesRegex(ValueError, "state base"):
            probe["compare_pair"](self.change(0x44E3B70, 0x35), 0x3F41380, 0x44E3B70, 628, 0, {})

    def test_original_frames(self):
        for i in range(4):
            doc = deepcopy(self.doc)
            doc["rows"][i] = doc["controls"][i]
            with self.subTest(i=i), self.assertRaisesRegex(ValueError, "frame differs"):
                probe["compare"](doc, self.image)

    def test_control_code(self):
        doc = deepcopy(self.doc)
        row = doc["controls"][0]
        row["body"] = "cc"+row["body"][2:]
        with self.assertRaisesRegex(ValueError, "compiler bytes"):
            probe["compare"](doc, self.image)

    def test_wrong_addend(self):
        doc = deepcopy(self.doc)
        doc["rows"][2]["addends"][0] = 0
        with self.assertRaisesRegex(ValueError, "field placement"):
            probe["compare"](doc, self.image)


if __name__ == "__main__":
    unittest.main()
