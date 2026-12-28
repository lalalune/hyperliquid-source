"""Linux x86-64 #115 logger-state admission and stream writer controls."""
from copy import deepcopy
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock

HERE = Path(__file__).resolve().parents[1]/"research/work-items/RE-002-i11364-unwind-sweep-foundation-log-writers"
probe = runpy.run_path(str(HERE/"replay.py"))


class LogWriters(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = probe["uc"].load_target()
        cls.doc = json.loads((HERE/"records.json").read_bytes())

    def change(self, start, pc):
        def body(a, n):
            data = bytearray(self.image.body(a, n))
            if a == start:
                i = next(probe["lib"]["decoder"]().disasm(bytes(data[pc-a:]), pc))
                data[pc-a+i.size-1] ^= 1
            return bytes(data)
        return Mock(wraps=self.image, body=body, slots=self.image.slots)

    def test_replay(self):
        ledger, edges = probe["compare"](self.doc, self.image)
        self.assertEqual(ledger, (HERE/"results.tsv").read_text())
        self.assertEqual(edges, json.loads((HERE/"edges.json").read_bytes()))
        self.assertEqual(sum(map(len, edges["placed"].values())), 157)
        self.assertEqual(len(edges["edges"]["replacement"]), 10)

    def test_daily_return_buffer_and_slots(self):
        for a, pc, reason in ((0x1545D20, 0x1545DC3, "daily output"),
                              (0x5A70F30, 0x5A70FD4, "daily handoff"),
                              (0x54283F0, 0x542842E, "writer call"),
                              (0x54284B0, 0x542862B, "writer call"),
                              (0x14C3B30, 0x14C3B6D, "period cell")):
            with self.subTest(pc=hex(pc)), self.assertRaisesRegex(ValueError, reason):
                probe["edges"](self.change(a, pc))

    def test_both_copies_and_logger_cleanup(self):
        for a, pc, reason in ((0x1546380, 0x1546458, "replacement copy"),
                              (0x1546380, 0x1546537, "replacement copy"),
                              (0x1546380, 0x154644E, "release old"),
                              (0x154C2C0, 0x154C4B9, "state calls"),
                              (0x15A6510, 0x15A6556, "logger config")):
            with self.subTest(pc=hex(pc)), self.assertRaisesRegex(ValueError, reason):
                probe["edges"](self.change(a, pc))

    def test_landing_ranges(self):
        for start, index, reason in ((0x1546380, 1, "release cleanup"),
                                     (0x154C2C0, 3, "state cleanup"),
                                     (0x1545D20, 2, "daily cleanup")):
            def frame(a):
                result = deepcopy(self.image.frame(a))
                if a == start:
                    off, length, pad, action = result["sites"][index]
                    result["sites"][index] = (off-1, length+1, pad, action)
                return result
            with self.subTest(start=hex(start)), self.assertRaisesRegex(ValueError, reason):
                probe["edges"](Mock(wraps=self.image, frame=frame, slots=self.image.slots))

    def test_unplaced_fields(self):
        for row in self.doc["rows"]:
            broken = deepcopy(row)
            broken["addends"][-1] = 0
            with self.subTest(a=hex(row["start"])), self.assertRaisesRegex(ValueError, "placement"):
                probe["place"](broken, self.image, probe["sources"]()[row["start"]])

    def test_padding_cannot_be_dropped(self):
        for group in ("controls", "rows"):
            doc = deepcopy(self.doc)
            doc[group][0]["frame"]["cfa"] += "00000000"
            with self.subTest(group=group), self.assertRaises(ValueError):
                probe["compare"](doc, self.image)
