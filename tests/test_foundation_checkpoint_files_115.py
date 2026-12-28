"""Node #115 checkpoint file probes and corruption controls."""
from copy import deepcopy
import json
from pathlib import Path
import runpy
import struct
import unittest
from unittest.mock import Mock

HERE = Path(__file__).resolve().parents[1]/"research/work-items/RE-002-i11364-unwind-sweep-foundation-checkpoint-files"
probe = runpy.run_path(str(HERE/"replay.py"))


class CheckpointFiles(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = probe["uc"].load_target()
        cls.saved = json.loads((HERE/"records.json").read_bytes())

    def changed(self, start, pos, replacement=None):
        def body(a, n):
            data = bytearray(self.image.body(a, n))
            if a == start:
                if replacement is None:
                    data[pos] ^= 1
                else:
                    struct.pack_into("<i", data, pos, replacement-a-pos-4)
            return bytes(data)
        return Mock(wraps=self.image, body=body, data=self.image.data,
                    fdes=self.image.fdes, slots=self.image.slots)

    def test_complete(self):
        ledger, observed = probe["compare"](self.saved, self.image)
        self.assertEqual(ledger, (HERE/"results.tsv").read_text())
        self.assertEqual(observed, json.loads((HERE/"branches.json").read_bytes()))
        self.assertEqual(len(observed["instructions"]), 66)
        self.assertEqual(sum(len(v["operands"]) for v in observed["placed"].values()), 62)
        self.assertEqual(len({r["record"] for r in self.saved["rows"]}), 3)

    def test_crossed_decoders(self):
        for a, off, dest in [(0x26A3610, 0x21F, 0x3EF18B0), (0x422E410, 0x29B, 0x1B44F30),
                             (0x3EF18B0, 0x4B, 0x1F3D760)]:
            with self.subTest(a=a), self.assertRaisesRegex(ValueError, "branch"):
                probe["context"](self.changed(a, off, dest))

    def test_key_length_name_and_tag(self):
        for a, off in [(0x1F3D760, 0x172), (0x404C260, 0x177), (0x3266520, 0x5AD),
                       (0x1B44F30, 0x59C), (0x422E410, 0x2A3)]:
            with self.subTest(a=a), self.assertRaisesRegex(ValueError, "branch"):
                probe["context"](self.changed(a, off))

    def test_previously_resolved_fields(self):
        for a, off in probe["EXTRA"]:
            with self.subTest(a=a, off=off), self.assertRaisesRegex(ValueError, "operand binding"):
                probe["compare"](self.saved, self.changed(a, off))

    def test_independent_reader_rejected(self):
        doc = deepcopy(self.saved)
        doc["rows"][-1]["names"][0] = "other"
        with self.assertRaisesRegex(ValueError, "same reader object"):
            probe["compare"](doc, self.image)

    def test_removal_and_predicate_branches(self):
        for a, off in [(0x1502770, 0x15), (0x153FE90, 0x153FEED-0x153FE90)]:
            with self.subTest(a=a), self.assertRaisesRegex(ValueError, "branch"):
                probe["context"](self.changed(a, off))
