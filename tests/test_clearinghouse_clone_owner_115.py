"""Regression for the #115 Locus.cls copy at 0x5b45e30."""
import csv
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i11362-clearinghouse-clone"


class ClearinghouseClone(unittest.TestCase):
    def test_field_evidence(self):
        with (PACKET / "fields.tsv").open(encoding="utf-8") as file:
            fields = list(csv.DictReader(file, delimiter="\t"))
        self.assertEqual(len(fields), 19)
        for key in ("member", "writer_call", "offset"):
            self.assertEqual(len({r[key] for r in fields}), len(fields))
        offsets = sorted(int(r["offset"], 16) for r in fields) + [0x510]
        for row in fields:
            at = int(row["sample_read"], 16)
            end = at + int(row["bytes"])
            start = int(row["offset"], 16)
            self.assertLess(at, offsets[offsets.index(start) + 1])
            self.assertGreater(end, start)
            self.assertLessEqual(end, 0x510)
        field = {r["member"]: r for r in fields}
        self.assertEqual(field["max_withdraw_leverage"]["reading_pc"], "0x5b47044")
        self.assertEqual(field["perform_auto_deleveraging"]["offset"], "0x508")

    def test_detached_replay(self):
        # The existing interpreter extensions change the process-wide decoder.
        log = subprocess.check_output([sys.executable, "-B", PACKET / "verify.py"], cwd=ROOT, text=True)
        self.assertIn("unchanged rows 0 source blocks 0", log)
        self.assertIn("leverage control rows 1", log)
        self.assertIn("Main 0/64/65 and cap sets 0/11/12, Hip3 sibling alias rejected, one name changed", log)
        self.assertIn("unchanged rows 6 source blocks 172 new blocks 172 blocks read by writer 157", log)
        self.assertIn("field visits 114 8ad02cdf4ca5800d446cac03d65268b57552a49b052c25015ea6ac459bb21689", log)
        self.assertIn("unchanged rows 21 source blocks 808 new blocks 808", log)
        self.assertIn("field visits 399 af8499856bdfe44ab32bef33fce4b68c03c184769f733d317f4ea4b6bdcc2693", log)
        self.assertIn("original and nested aliases rejected", log)


if __name__ == "__main__":
    unittest.main()
