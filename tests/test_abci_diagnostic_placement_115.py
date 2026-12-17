import importlib.util
import json
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-009-node115-abci-diagnostic-placement"
spec = importlib.util.spec_from_file_location("abci_diagnostic_placement", PACKET / "rebuild.py")
diag = importlib.util.module_from_spec(spec)
spec.loader.exec_module(diag)


class DiagnosticPlacement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.t = diag.Target()
        cls.report = json.loads((PACKET / "records.json").read_bytes())
        cls.units = cls.report["units"]
        cls.source = (PACKET / "source.bin").read_bytes()

    def test_complete_replay(self):
        report, linked = diag.replay(self.t, self.units, self.source, self.report["literal"])
        self.assertEqual(self.report, report)
        self.assertEqual(linked, (PACKET / "linked.bin").read_bytes())
        self.assertEqual((report["before"], report["after"]), (1480, 1758))
        self.assertEqual(len(report["warnings"]), 3)

    def test_holdout(self):
        expected = diag.predict(self.t, self.units, self.source)
        original = self.t.data
        blank = bytearray(original)
        for start in diag.HELD:
            section = self.t.section(start)
            offset = section["offset"] + start - section["address"]
            size = len(self.t.body(start))
            blank[offset:offset+size] = bytes(size)
        try:
            self.t.data = blank
            self.assertEqual(expected, diag.predict(self.t, self.units, self.source))
        finally:
            self.t.data = original

    def test_displacements_and_opcodes(self):
        count = 0
        for row in self.report["records"]:
            start = row["start"]
            native = self.t.body(start)
            unit = self.units[row["role"]]
            code = diag.unit_body(unit, self.source)
            fields = unit["relocations"]
            self.assertFalse(diag.compare(bytes([code[0] ^ 1]) + code[1:], native, fields)["relocation_qualified"])
            for i in range(len(fields)):
                shifted = row["destinations"].copy()
                shifted[i] += 8
                candidate = diag.place(code, start, fields, shifted)
                self.assertTrue(diag.compare(candidate, native, fields)["relocation_qualified"])
                self.assertNotEqual(candidate, native)
                count += 1
        self.assertEqual(count, 74)

    def test_wrong_literal_length_and_display_slot(self):
        with self.assertRaisesRegex(ValueError, "message span"):
            diag.warning_sites(self.t, dict(self.report["literal"], tag=17))
        for row in self.report["records"]:
            if row["role"] == "message":
                self.assertEqual(self.t.relative[row["destinations"][0]], 0x1688720)
                wrong = [0x64e0b10, *row["destinations"][1:]]
                unit = self.units["message"]
                self.assertNotEqual(diag.place(diag.unit_body(unit, self.source), row["start"],
                                               unit["relocations"], wrong), self.t.body(row["start"]))
