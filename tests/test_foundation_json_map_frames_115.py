"""Node #115 JSON reader placements and the two vault construction paths."""
from copy import deepcopy
import json
from pathlib import Path
import runpy
import unittest

PACKET = Path(__file__).resolve().parents[1]/"research/work-items/RE-002-i11364-unwind-sweep-foundation-json-maps"
probe = runpy.run_path(str(PACKET/"replay.py"))
cs = probe["cs"]


class JsonMapFrames(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = probe["uc"].load_target()
        cls.original = json.loads((PACKET/"records.json").read_bytes())
        cls.md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        cls.md.detail = True

    def setUp(self):
        self.doc = deepcopy(self.original)
        self.rows = {row["start"]: row for row in self.doc["rows"]}
        self.plan = probe["plan"]()

    def compare(self):
        return probe["compare"](self.doc, self.image)

    def test_full_placements_and_control(self):
        summary, ledger = self.compare()
        self.assertEqual(summary, json.loads((PACKET/"placements.json").read_bytes()))
        self.assertEqual(ledger, (PACKET/"results.tsv").read_text())
        self.assertEqual(sum(n for n, *_ in self.plan.values()), 5679)
        self.assertEqual([pair["size"] for pair in summary["pairs"]], [450, 403, 362, 345])
        self.assertEqual(summary["messagepack"]["differences"],
                         [[203, 22, 21], [221, 21, 22], [457, 21, 22], [475, 22, 21]])
        self.assertNotIn(0x596C600, self.rows)
        self.assertTrue(set(probe["COLLECT"]).isdisjoint(self.rows))
        self.assertEqual([len(bytes.fromhex(self.rows[a]["frame"]["lsda"])) for a in sorted(probe["READERS"])],
                         [49, 73, 39, 17])

    def test_missing_tree_copy(self):
        self.doc["rows"].remove(self.rows[0x515D960])
        with self.assertRaisesRegex(ValueError, "missing"):
            self.compare()

    def test_rehashed_lsda(self):
        row = self.rows[0x372B480]
        frame = row["frame"]
        frame["lsda"] = frame["lsda"][:-2] + ("ff" if frame["lsda"][-2:] != "ff" else "00")
        shared = probe["shared"]
        row["record"] = shared["ledger"].frame_digest(shared["decode"](frame))
        with self.assertRaisesRegex(ValueError, "frame differs"):
            self.compare()

    def test_wrong_caller_site(self):
        self.plan[0x372B480][2][0] = (0x3C77A10, 0x3C77C43)
        with self.assertRaisesRegex(ValueError, "caller destination"):
            probe["callers"](self.image, self.plan, self.md)

    def test_wrong_growth_slot_with_same_target(self):
        a = 0x372B480
        self.plan[a][3][3] = 0x64E6698
        with self.assertRaisesRegex(ValueError, "placed code"):
            probe["place"](self.rows[a], self.plan[a], self.image, self.md)

    def test_wrong_decoder_symbol(self):
        self.rows[0x372B480]["names"][1:3] = self.rows[0x372B480]["names"][2:0:-1]
        with self.assertRaisesRegex(ValueError, "vault decoders"):
            self.compare()

    def test_wrong_literal(self):
        self.rows[0x27969D0]["data"][0][0] = b"duplicate Key".hex()
        with self.assertRaisesRegex(ValueError, "duplicate key"):
            self.compare()

    def test_old_reader_line(self):
        data = self.rows[0x421A240]["data"][0]
        data[0] = data[0][:32] + (597).to_bytes(4, "little").hex() + data[0][40:]
        with self.assertRaisesRegex(ValueError, "line and column"):
            self.compare()

    def test_missing_alias(self):
        self.rows[0x436EDB0]["aliases"].clear()
        with self.assertRaisesRegex(ValueError, "compiler aliases"):
            self.compare()

    def test_long_constructor_uses_its_own_sort_alias(self):
        self.doc["longer"]["names"][3] = self.rows[0x436EDB0]["symbol"]
        with self.assertRaisesRegex(ValueError, "constructor callees"):
            self.compare()

    def test_long_constructor_changed_stride(self):
        row = self.doc["longer"]
        raw = bytearray.fromhex(row["body"])
        self.assertEqual(raw[0x63], 72)
        raw[0x63] = 71
        row["body"] = raw.hex()
        with self.assertRaisesRegex(ValueError, "constructor operands"):
            self.compare()

    def test_wrong_addend(self):
        self.rows[0x456C970]["addends"][0] = 0
        with self.assertRaisesRegex(ValueError, "field addend"):
            self.compare()


if __name__ == "__main__":
    unittest.main()
