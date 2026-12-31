# SPDX-License-Identifier: MIT
"""The #115 fee controls must change the right requests for the right reasons."""

import importlib.util
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
ITEM = ROOT / "research/work-items/RE-010-i11358-spot-perp-fee"
spec = importlib.util.spec_from_file_location("fee_effects_115", ITEM / "fee_effects.py")
effects = importlib.util.module_from_spec(spec)
spec.loader.exec_module(effects)


class FeeEffects(unittest.TestCase):
    def test_all_five_control_sites(self):
        # The verifier pins the capture, checks the call targets and runs
        # the unchanged observations before each group of counterfactuals.
        result = subprocess.check_output([sys.executable, "-B", ITEM / "verify.py"], cwd=ROOT, text=True)
        self.assertEqual(result.splitlines(), [
            "80 spot sends matched", "12 queue requests matched",
            "0x2bff858 matched 9 changed queue requests",
            "0x2bfcbf6 matched 24 changed spot requests",
            "0x2bfcbc7 matched 40 changed spot requests",
            "0x2bfdf3c matched 18 changed spot requests",
            "0x2bfc282 matched 42 changed spot requests",
        ])

    def test_mark_edit_rejects_incidental_differences(self):
        reference = (ITEM / "cases.tsv").read_text()
        header, *rows = reference.splitlines()
        cols = header.split("\t")
        observed = [r.split("\t") for r in rows]
        # The last control should only set the unpaid bit on paid rows.
        sender = cols.index("sender_record")
        for row in observed:
            if row[cols.index("result")] == "tag:0x1a2":
                self.assertTrue(row[sender].endswith("/0"))
                row[sender] = row[sender][:-1] + "1"

        def check():
            changed = "\n".join([header] + ["\t".join(row) for row in observed]) + "\n"
            return effects.check(0x2BFC282, reference, changed, None, None)

        self.assertEqual(check(), 42)
        self.assertEqual(observed[4][sender], "-200/1")
        self.assertEqual(observed[0][cols.index("result")], "tag:0x105")
        # Each alternative would have sufficed for a mere inequality check.
        for index, field, bad in ((4, "balance", "1"), (0, "result", "tag:0x1a2"),
                                  (4, "sender_record", "-199/1")):
            with self.subTest(field=field):
                col = cols.index(field)
                saved = observed[index][col]
                observed[index][col] = bad
                with self.assertRaisesRegex(ValueError, f"unexpected effect at 0x2bfc282, request {index + 1}$"):
                    check()
                observed[index][col] = saved


if __name__ == "__main__":
    unittest.main()
