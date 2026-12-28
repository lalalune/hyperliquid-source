"""RE-001 #3906, RE-002 #11364. Monitor helpers in Linux node #115."""
from copy import deepcopy
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock

HERE = Path(__file__).resolve().parents[1] / "research/work-items/RE-002-i11364-unwind-sweep-foundation-read-helpers"
probe = runpy.run_path(str(HERE / "replay.py"))


class ReadHelperFrames(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = probe["uc"].load_target()
        cls.saved = json.loads((HERE / "records.json").read_bytes())

    def setUp(self):
        self.doc = deepcopy(self.saved)
        self.rows = {r["start"]: r for r in self.doc["rows"]}

    def test_replay(self):
        ledger, report = probe["compare"](self.doc, self.image)
        self.assertEqual(ledger, (HERE / "results.tsv").read_text())
        self.assertEqual(report, json.loads((HERE / "placements.json").read_bytes()))
        self.assertEqual(len(ledger.splitlines()), 10)
        self.assertEqual(sum(len(r["body"])//2 for r in self.rows.values()), 4110)
        self.assertEqual(sum(len(r["destinations"]) for r in report["placed"].values()), 150)
        calls = report["calls"]
        self.assertEqual(len(calls), 13)
        self.assertEqual([c["pc"] for c in calls if c["target"] == "0x1536720"],
                         ["0x1501ff6", "0x1535f39", "0x1561c3f", "0x1561da2"])
        self.assertEqual([c["pc"] for c in calls if c["target"] == "0x1502b80"],
                         ["0x1535dc7", "0x1535e9c", "0x1535f5c"])

    def test_call_slots(self):
        for slot in [0x64E09C8, 0x64E0A50, 0x64E0ED0, 0x64E0960, 0x64E0A28]:
            with self.subTest(slot=hex(slot)):
                image = Mock(wraps=self.image, slots={**self.image.slots, slot: "0x0"})
                with self.assertRaisesRegex(ValueError, "call slot"):
                    probe["compare"](self.doc, image)

    def test_argument_and_indirect_register(self):
        def changed(pc):
            def body(a, n):
                data = bytearray(self.image.body(a, n))
                if a <= pc < a+n:
                    data[pc-a] ^= 1
                return bytes(data)
            return body

        for pc, why in [(0x1501FD8, "command mode"), (0x1535F35, "command mode"),
                        (0x1561C39, "command mode"), (0x1561D99, "command mode"),
                        (0x1567C96, "age load"), (0x1567E6A, "age register"),
                        (0x1568066, "age register")]:
            with self.subTest(pc=hex(pc)):
                image = Mock(wraps=self.image, slots=self.image.slots)
                image.body.side_effect = changed(pc)
                with self.assertRaisesRegex(ValueError, why):
                    probe["edges"](probe["lib"]["decoder"](), image, self.rows)

    def test_swapped_retry(self):
        row = self.rows[0x1535D50]
        i = row["names"].index(self.rows[0x1561970]["symbol"])
        row["names"][i] = self.rows[0x1561BB0]["symbol"]
        with self.assertRaisesRegex(ValueError, "retry specialization"):
            probe["compare"](self.doc, self.image)

    def test_addends(self):
        count = 0
        for row in self.rows.values():
            for i, add in enumerate(row["addends"]):
                if add == 20:
                    row["addends"][i] = -4
                    with self.assertRaisesRegex(ValueError, "operand tuple"):
                        probe["place"](probe["lib"]["decoder"](), self.image, row)
                    row["addends"][i] = add
                    count += 1
        self.assertEqual(count, 4)

    def test_control_substitution(self):
        for ctrl in self.doc["controls"]:
            row = self.rows[ctrl["start"]]
            original = row.copy()
            row.update(record=ctrl["record"], frame=ctrl["frame"])
            with self.assertRaisesRegex(ValueError, "frame differs"):
                probe["compare"](self.doc, self.image)
            row.update(original)

    def test_control_padding(self):
        row = self.doc["controls"][0]
        row["frame"]["cfa"] = row["frame"]["cfa"][:-2]+"01"
        shared = probe["shared"]
        row["record"] = shared["ledger"].frame_digest(shared["decode"](row["frame"]))
        with self.assertRaisesRegex(ValueError, "control padding"):
            probe["compare"](self.doc, self.image)

    def test_missing_and_duplicate(self):
        for rows in [self.doc["rows"][:-1], self.doc["rows"]+[self.doc["rows"][-1]]]:
            with self.assertRaisesRegex(ValueError, "missing, repeated"):
                probe["compare"](dict(self.doc, rows=rows), self.image)
