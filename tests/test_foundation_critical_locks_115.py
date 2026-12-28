"""Verify the #115 critical-message lock, worker and state initializer placements."""
from copy import deepcopy
import json
from pathlib import Path
import runpy
import unittest

PACKET = Path(__file__).resolve().parents[1]/"research/work-items/RE-002-i11364-unwind-sweep-foundation-critical-locks"
probe = runpy.run_path(str(PACKET/"replay.py"))
cs = probe["cs"]


class CriticalLocks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = probe["uc"].load_target()
        cls.original = json.loads((PACKET/"records.json").read_bytes())
        cls.md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        cls.md.detail = True

    def setUp(self):
        self.doc = deepcopy(self.original)
        self.rows = {row["start"]: row for row in self.doc["rows"]}

    def compare(self):
        return probe["compare"](self.doc, self.image)

    def test_records_and_controls(self):
        summary, ledger = self.compare()
        self.assertEqual(summary, json.loads((PACKET/"placements.json").read_bytes()))
        self.assertEqual(ledger, (PACKET/"results.tsv").read_text())
        self.assertEqual(sum(len(r["body"])//2 for r in self.rows.values()), 4085)
        self.assertEqual(len(summary["calls"]), 8)
        self.assertEqual([self.rows[a]["fde"] for a in (0x150C020, 0x1544990)],
                         [[664, 708, 824], [708, 824, 824]])
        self.assertEqual(len(self.doc["controls"]), 2)
        for r in self.doc["controls"]:
            best = self.rows[r["start"]]
            self.assertEqual(best["body"], r["body"])
            self.assertEqual(best["frame"]["cfa"]+"00000000", r["frame"]["cfa"])

    def test_data_scope(self):
        results = self.compare()[0]["functions"]
        mismatches = {int(k, 16) for a, row in self.rows.items() for k, v in row["data"].items()
                      if int(k, 16) in probe["LOCATIONS"] and results[hex(a)]["linked"][k] != v}
        self.assertEqual(mismatches, {0x63FC1B8, 0x63FC1D0, 0x63FDDC0, 0x6401258, 0x64015B8})

    def test_wrong_tls_register(self):
        r = self.rows[0x154BEC0]
        raw = bytearray.fromhex(r["body"])
        raw[0x68] ^= 8
        r["body"] = raw.hex()
        with self.assertRaises(ValueError):
            self.compare()

    def test_wrong_tls_binding(self):
        r = self.rows[0x154CD10]
        r["names"][0] = "WORKER_THREAD_STATE"
        with self.assertRaisesRegex(ValueError, "TLS operand"):
            self.compare()

    def test_swapped_callback_bodies_do_not_establish_roles(self):
        a, b = self.rows[0x15D2ED0], self.rows[0x15D8450]
        self.assertEqual(a["body"], b["body"])
        a["symbol"], b["symbol"] = b["symbol"], a["symbol"]
        with self.assertRaisesRegex(ValueError, "symbol role"):
            self.compare()

    def test_swapped_capture_destruction(self):
        a = self.rows[0x154C2C0]
        pos = next(i for i, s in enumerate(a["names"]) if "driver..Log" in s)
        a["names"][pos] = a["names"][pos].replace("driver..Log", "driver..Critical")
        with self.assertRaisesRegex(ValueError, "scope destructor"):
            self.compare()

    def test_unknown_control_padding(self):
        r = self.doc["controls"][0]
        r["frame"]["cfa"] = r["frame"]["cfa"][:-2]+"01"
        with self.assertRaisesRegex(ValueError, "control padding"):
            self.compare()

    def test_wrong_empty_table_addend(self):
        r = self.rows[0x1511B10]
        r["addends"][0] = -4
        with self.assertRaisesRegex(ValueError, "signed addend"):
            self.compare()

    def test_handler_destination(self):
        a = 0x1544990
        _, model, dest = probe["plan"]()[a]
        dest[2] = 0x1544990
        with self.assertRaisesRegex(ValueError, "placed body"):
            probe["place"](self.rows[a], model, dest, self.image, self.md)

    def test_rehashed_exception_record(self):
        row = self.rows[0x1544990]
        frame = row["frame"]
        frame["lsda"] = bytes([int(frame["lsda"][:2], 16) ^ 1]).hex() + frame["lsda"][2:]
        shared = probe["shared"]
        row["record"] = shared["ledger"].frame_digest(shared["decode"](frame))
        with self.assertRaisesRegex(ValueError, "frame differs"):
            self.compare()

    def test_wrong_critical_location(self):
        self.rows[0x150C020]["data"]["0x63fc1b8"][1] += 1
        with self.assertRaisesRegex(ValueError, "critical caller"):
            self.compare()

    def test_missing_library_cleanup(self):
        self.doc["rows"].remove(self.rows[0x150C320])
        with self.assertRaisesRegex(ValueError, "missing"):
            self.compare()


if __name__ == "__main__":
    unittest.main()
