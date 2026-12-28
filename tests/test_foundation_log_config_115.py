"""Offline #115 controls for the logger builder and stream path."""
from copy import deepcopy
import json
import lzma
from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock

HERE = Path(__file__).resolve().parents[1]/"research/work-items/RE-002-i11364-unwind-sweep-foundation-log-config"
probe = runpy.run_path(str(HERE/"replay.py"))


class LogConfig(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = probe["uc"].load_target()
        cls.doc = json.loads((HERE/"records.json").read_bytes())
        cls.trace = lzma.decompress((HERE/"trace.txt.xz").read_bytes())

    def test_replay(self):
        ledger, observed = probe["compare"](self.doc, self.image, self.trace)
        self.assertEqual(ledger, (HERE/"results.tsv").read_text())
        self.assertEqual(observed, json.loads((HERE/"branches.json").read_bytes()))
        self.assertEqual(len(observed["helper"]), 15)
        self.assertEqual(observed["matrix"]["loggers"], 3120)
        self.assertFalse(observed["builder"]["equal"])

    def test_mode_threshold_and_assertion(self):
        for start, pc in ((0x15A3B90, 0x15A3C59), (0x15A3B90, 0x15A3D18),
                          (0x15A3B90, 0x15A3F85), (0x15A3B90, 0x15A427B),
                          (0x15A3B90, 0x15A4A15), (0x15A3B90, 0x15A5054),
                          (0x153D770, 0x153D788), (0x15B49E0, 0x15B49E7)):
            def change(a, n):
                body = bytearray(self.image.body(a, n))
                if a == start:
                    op = next(probe["lib"]["decoder"]().disasm(bytes(body[pc-a:]), pc))
                    body[pc-a+op.size-1] ^= 1
                return bytes(body)
            with self.subTest(pc=hex(pc)), self.assertRaisesRegex(ValueError, f"instruction {pc:#x}"):
                probe["sites"](Mock(wraps=self.image, body=change))

    def test_label_tables_and_vtable(self):
        for slot in (0x63FD9B0, 0x6400220, 0x63FFB98):
            slots = {**self.image.slots, slot: self.image.slots[0x6400228]}
            with self.subTest(slot=hex(slot)), self.assertRaisesRegex(ValueError, "labels|slot"):
                probe["data"](Mock(wraps=self.image, slots=slots, data=self.image.data))

    def test_helper_fields_and_unwind(self):
        for field in ("addends", "frame", "body"):
            doc = deepcopy(self.doc)
            row = doc["rows"][0]
            if field == "frame":
                row["frame"]["cfa"] += "00"
            elif field == "body":
                row["body"] = "00"+row["body"][2:]
            else:
                row["addends"][0] += 4
            with self.subTest(field=field), self.assertRaises(ValueError):
                probe["compare"](doc, self.image, self.trace)

    def test_precedence_and_filter(self):
        for source in (b"F::", b"F:custom/", b"F:out:", b"/trade/", b"Some(Error)", b"|-|"):
            self.assertIn(source, self.trace)
            with self.subTest(source=source), self.assertRaisesRegex(ValueError, "decision"):
                probe["matrix"](self.trace.replace(source, b"wrong", 1))
        with self.assertRaisesRegex(ValueError, "trailing"):
            probe["matrix"](self.trace + b"extra\n")
