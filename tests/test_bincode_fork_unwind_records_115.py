"""Unwind records of 65 registered node #115 serialization windows. Nothing captured executes."""
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-node115-bincode-fork-unwind-records"


class UnwindRecords(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = runpy.run_path(str(PACKET / "verify.py"))
        cls.target = cls.v["Target"]((ROOT / cls.v["TARGET"]).read_bytes())
        cls.rows = json.loads((PACKET / "records.json").read_text())["windows"]

    def test_every_record_equals_the_target(self):
        res = self.v["check_records"](self.target, self.rows)
        self.assertEqual(65, len(res))
        for r in res:
            self.assertTrue(r["range_equal"] and r["program_equal"] and r["cie_equal"] and r["hdr_entry"], r)
        self.assertEqual(14549, sum(r["size"] for r in res))
        self.assertEqual(1460, sum(r["program_bytes"] for r in res))

    def test_controls_are_rejected(self):
        ctl = self.v["controls"](self.target, self.rows)
        self.assertEqual(ctl["controls"], ctl["rejected"])
        self.assertEqual(30, ctl["distinct_programs"])

    def test_a_changed_program_is_rejected(self):
        rows = json.loads(json.dumps(self.rows, sort_keys=True))
        rows[0]["program"] = rows[-1]["program"] if rows[0]["program"] != rows[-1]["program"] else "01" + rows[0]["program"][2:]
        self.assertFalse(self.v["check_records"](self.target, rows)[0]["program_equal"])

    def test_one_shared_cie(self):
        self.assertEqual(1, len({r["cie"] for r in self.rows}))


if __name__ == "__main__":
    unittest.main()
