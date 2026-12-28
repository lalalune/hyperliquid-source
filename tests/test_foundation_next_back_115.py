"""Linux #115 L1Map reverse iteration. Full body, caller and layout controls."""
from copy import deepcopy
import json
from pathlib import Path
import runpy
import unittest

PACKET = Path(__file__).resolve().parents[1]/"research/work-items/RE-002-i11364-unwind-sweep-foundation-next-back"
probe = runpy.run_path(str(PACKET/"replay.py"))


class NextBack(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = probe["uc"].load_target()
        cls.doc = json.loads((PACKET/"records.json").read_bytes())

    def setUp(self):
        self.capture = deepcopy(self.doc)

    def rejects(self, why):
        with self.assertRaisesRegex(ValueError, why):
            probe["compare"](self.capture, self.image)

    def test_replay(self):
        summary, ledger = probe["compare"](self.capture, self.image)
        self.assertEqual(ledger, (PACKET/"results.tsv").read_text())
        self.assertEqual(summary, json.loads((PACKET/"placements.json").read_bytes()))
        self.assertEqual(len(ledger.splitlines()), 5)
        self.assertEqual(len({pc for sites in summary["callers"].values() for pc in sites}), 177)

    def test_wrong_helper(self):
        md = probe["cs"].Cs(probe["cs"].CS_ARCH_X86, probe["cs"].CS_MODE_64)
        md.detail = True
        for row in self.capture["rows"]:
            low, high = probe["LOW"], probe["HIGH"]
            wrong = high if probe["PLAN"][row["start"]][2] == low else low
            with self.subTest(a=row["start"]), self.assertRaisesRegex(ValueError, "placed bytes"):
                probe["place"](row, [wrong], self.image, md)

    def test_length_and_content(self):
        row = self.capture["rows"][0]
        original = bytes.fromhex(row["body"])
        for invalid in (original[:-1], original + b"\x00"):
            row["body"] = invalid.hex()
            self.rejects("full function extent")
        for i in (0, 0x32, 0x3D, 0x48, 73):
            buf = bytearray(original)
            buf[i] ^= 1
            row["body"] = buf.hex()
            self.rejects("code differs")

    def test_same_length_controls_cannot_replace_match(self):
        for ctrl in self.capture["controls"].values():
            self.capture["rows"][0]["body"] = ctrl["body"]
            self.rejects("code differs")

    def test_missing_controls(self):
        self.capture["controls"].popitem()
        self.rejects("control types")

    def test_wrong_source_line(self):
        d = self.capture["trees"][0]["data"][0]
        raw = bytearray.fromhex(d[0])
        raw[16] ^= 1
        d[0] = raw.hex()
        self.rejects("compiler location")

    def test_cfa_padding(self):
        row = self.capture["trees"][1]
        row["frame"]["cfa"] += "00000000"
        shared = probe["shared"]
        row["record"] = shared["ledger"].frame_digest(shared["decode"](row["frame"]))
        self.rejects("frame differs")

    def test_missing_copy(self):
        self.capture["rows"].pop()
        self.rejects("missing, repeated or unordered start")


if __name__ == "__main__":
    unittest.main()
