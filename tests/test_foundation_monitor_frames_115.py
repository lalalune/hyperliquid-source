"""Node #115 production monitor, disk usage, and watch-list placements."""
from copy import deepcopy
import json
from pathlib import Path
import runpy
import unittest

PACKET = Path(__file__).resolve().parents[1]/"research/work-items/RE-002-i11364-unwind-sweep-foundation-monitor"
probe = runpy.run_path(str(PACKET/"replay.py"))


class MonitorFrames(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = probe["uc"].load_target()
        cls.doc = json.loads((PACKET/"records.json").read_bytes())

    def setUp(self):
        self.capture = deepcopy(self.doc)
        self.rows = {r["start"]: r for r in self.capture["rows"]}

    def rejects(self, error):
        with self.assertRaisesRegex(ValueError, error):
            probe["compare"](self.capture, self.image)

    def test_combined(self):
        placed, ledger = probe["compare"](self.capture, self.image)
        self.assertEqual(placed, json.loads((PACKET/"placements.json").read_bytes()))
        self.assertEqual(ledger, (PACKET/"results.tsv").read_text())
        self.assertEqual(len(ledger.splitlines()), 7)
        self.assertEqual(placed["methods"], ["0x1568840", "0x1565360", "0x1565360"])
        self.assertEqual(len(placed["calls"]), 4)

    def test_state_offsets(self):
        checked = 0
        for row in self.rows.values():
            for i, add in enumerate(row["addends"]):
                if add == 20:
                    row["addends"][i] = -4
                    self.rejects("ELF addend")
                    row["addends"][i] = add
                    checked += 1
        self.assertEqual(checked, 6)

    def test_redirect_startup(self):
        self.rows[0x1534ED0]["names"][5] = self.rows[0x155FAE0]["symbol"]
        self.rejects("startup edge")

    def test_redirect_usage(self):
        self.rows[0x155FAE0]["names"][1] = self.rows[0x1534ED0]["symbol"]
        self.rejects("usage edge")

    def test_missing_twin(self):
        self.capture["rows"].remove(self.rows[0x1568840])
        self.rejects("missing, repeated or unordered start")

    def test_wrong_drop_glue(self):
        self.capture["cleanup"]["symbol"] = self.rows[0x1565360]["symbol"]
        self.rejects("drop symbol")

    def test_earlier_padding(self):
        for a in (0x1565360, 0x15643A0):
            row = self.rows[a]
            saved = deepcopy(row)
            row["frame"]["cfa"] += "00000000"
            shared = probe["shared"]
            row["record"] = shared["ledger"].frame_digest(shared["decode"](row["frame"]))
            self.rejects("frame differs")
            row.update(saved)

    def test_endpoints(self):
        for row in [*self.rows.values(), self.capture["cleanup"]]:
            original = row["body"]
            for i in (0, -1):
                raw = bytearray.fromhex(original)
                raw[i] ^= 1
                row["body"] = raw.hex()
                self.rejects("code differs|field bounds")
                row["body"] = original


if __name__ == "__main__":
    unittest.main()
