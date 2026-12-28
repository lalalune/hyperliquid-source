"""Node #115 JSON map caller, key, value, growth and exception controls."""
from copy import deepcopy
import json
from pathlib import Path
import runpy
import struct
import unittest
from unittest.mock import Mock

HERE = Path(__file__).resolve().parents[1]/"research/work-items/RE-002-i11364-unwind-sweep-foundation-json-keys"
probe = runpy.run_path(str(HERE/"replay.py"))


class JsonKeys(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = probe["uc"].load_target()
        cls.saved = json.loads((HERE/"records.json").read_bytes())

    def change(self, start, pos, dest=None):
        def body(a, n):
            data = bytearray(self.image.body(a, n))
            if a == start:
                if dest is None:
                    data[pos] ^= 1
                else:
                    struct.pack_into("<i", data, pos, dest-a-pos-4)
            return bytes(data)
        return Mock(wraps=self.image, body=body, fdes=self.image.fdes,
                    data=self.image.data, slots=self.image.slots)

    def test_all(self):
        ledger, observed = probe["compare"](self.saved, self.image)
        self.assertEqual(ledger, (HERE/"results.tsv").read_text())
        self.assertEqual(observed, json.loads((HERE/"branches.json").read_bytes()))
        readers = list(observed["readers"].values())
        self.assertEqual(len(readers), 9)
        self.assertEqual(sum(len(r["operands"]) for r in readers), 108)
        self.assertEqual(sum(len(r["instructions"]) for r in readers), 120)
        self.assertEqual(len({r["body"] for r in self.saved["rows"]}), 4)

    def test_crossed_growth_slots(self):
        self.assertEqual(self.image.slots[0x64E6530], self.image.slots[0x64E6900])
        for a, slot in [(0x278B290, 0x64E6900), (0x3724830, 0x64E6530)]:
            with self.subTest(a=a), self.assertRaisesRegex(ValueError, "linked operand"):
                probe["compare"](self.saved, self.change(a, 219, slot))

    def test_adjacent_accessors_and_values(self):
        for a, start, pos, dest in [(0x278B290, 0x278B290, 0x76, 0x3F47D40),
                                    (0x3741960, 0x3741960, 0x92, 0x3F49880),
                                    (0x27B5930, 0x1DBD750, 0x92, 0x1F89700),
                                    (0x3743370, 0x3F48840, 0xCF, 0x3877390),
                                    (0x375A4F0, 0x3CAF8E0, 0x233, 0x3763F50)]:
            with self.subTest(a=a), self.assertRaisesRegex(ValueError, "instruction"):
                probe["context"](self.change(start, pos, dest), a)

    def test_tags_and_stride(self):
        for a, off in [(0x3758E60, 0xC3), (0x27B5930, 0x9A), (0x3743370, 0x68)]:
            with self.subTest(a=a), self.assertRaisesRegex(ValueError, "instruction"):
                probe["context"](self.change(a, off), a)

    def test_resume_calls(self):
        for pos in (773, 800):
            with self.subTest(pos=pos), self.assertRaisesRegex(ValueError, "linked operand"):
                probe["compare"](self.saved, self.change(0x3763F50, pos))

    def test_cfa_corruption(self):
        doc = deepcopy(self.saved)
        doc["rows"][0]["frame"]["cfa"] += "00"
        with self.assertRaises(ValueError):
            probe["compare"](doc, self.image)
