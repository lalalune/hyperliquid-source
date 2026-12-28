"""RE-001 #3906 / RE-002 #11364. Retain both shorter and padded compiler records."""
from copy import deepcopy
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock

HERE = Path(__file__).resolve().parents[1]/"research/work-items/RE-002-i11364-unwind-sweep-foundation-client-age"
packet = runpy.run_path(str(HERE/"replay.py"))


class ClientAgeFrames(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = packet["uc"].load_target()
        cls.doc = json.loads((HERE/"records.json").read_bytes())

    def setUp(self):
        self.data = deepcopy(self.doc)

    def test_replay(self):
        ledger, report = packet["compare"](self.data, self.image)
        self.assertEqual(ledger, (HERE/"results.tsv").read_text())
        self.assertEqual(report, json.loads((HERE/"placements.json").read_bytes()))
        self.assertEqual([len(row["placed"]["destinations"]) for row in report.values()], [17, 28])
        self.assertEqual(len(ledger.splitlines()), 3)

    def test_padded_record_cannot_pass_as_exact(self):
        for row, ctrl in zip(self.data["rows"], self.data["controls"], strict=True):
            with self.subTest(pc=row["start"]):
                doc = deepcopy(self.doc)
                entry = next(r for r in doc["rows"] if r["start"] == row["start"])
                entry.update(frame=ctrl["frame"], record=ctrl["record"])
                with self.assertRaisesRegex(ValueError, "frame differs"):
                    packet["compare"](doc, self.image)

    def test_extra_cfi_bytes(self):
        ctrl = self.data["controls"][1]
        ctrl["frame"]["cfa"] = ctrl["frame"]["cfa"][:-2]+"01"
        shared = packet["shared"]
        ctrl["record"] = shared["ledger"].frame_digest(shared["decode"](ctrl["frame"]))
        with self.assertRaisesRegex(ValueError, "control CFI"):
            packet["compare"](self.data, self.image)

    def test_redirected_read(self):
        for slot, why in [(0x64E0A50, "GOT binding"), (0x64E0ED0, "GOT binding"),
                          (0x64E1250, "caller slot"), (0x64E1378, "caller slot")]:
            image = Mock(wraps=self.image, slots={**self.image.slots, slot: "0x0"})
            with self.subTest(slot=hex(slot)), self.assertRaisesRegex(ValueError, why):
                packet["compare"](self.data, image)

    def test_addend(self):
        for group in ("rows", "controls"):
            self.data[group][0]["addends"][1] = 0
        with self.assertRaisesRegex(ValueError, "relocation"):
            packet["compare"](self.data, self.image)

    def test_missing_frame(self):
        self.data["rows"].pop()
        with self.assertRaisesRegex(ValueError, "missing"):
            packet["compare"](self.data, self.image)
