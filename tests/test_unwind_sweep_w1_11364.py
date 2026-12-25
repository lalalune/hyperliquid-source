"""RE-002 #11364: tests for the Slice 1 bulk unwind comparison supplement."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11364-unwind-sweep-w1"

SPEC = importlib.util.spec_from_file_location("unwind_sweep_w1_11364", PACKET / "verify.py")
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


class UnwindSweepW1_11364(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = mod.unwind.load_target()

    def test_committed_supplement_verdicts(self):
        rows, _, totals = mod.check(self.target)
        self.assertGreaterEqual(rows, 6107)
        self.assertGreaterEqual(totals["open.equal"]["windows"], 5860)
        self.assertEqual(sum(v["windows"] for v in totals.values()), rows)

    def test_negative_controls_all_rejected(self):
        results = mod.controls(self.target)
        self.assertGreaterEqual(len(results), 6)
        for name, outcome in results:
            self.assertEqual(outcome, "rejected", f"negative control accepted: {name}")

    def rows(self):
        return [line.split("\t") for line in (PACKET / "results.tsv").read_text().splitlines()[1:]]

    def open_in_ledger(self, rows, ledger):
        """Index of a row whose prior is an open verdict of the bulk ledger alone (not of build-variants)."""
        later = mod.later_variant_rows(ledger)
        return next(n for n, r in enumerate(rows) if r[2] == "padding" and int(r[0], 16) not in later
                    and ledger.get(int(r[0], 16), ("-",))[0] == "padding")

    def test_window_closed_by_a_kept_build_is_allowed(self):
        ledger, rows = mod.compare.ledger(), self.rows()
        # 0x3bfa110: open here (call-site-ranges), equal in the bulk ledger since amend.py folded in its kept build.
        row = next(r for r in rows if r[0] == "3bfa110")
        self.assertEqual(row[2], "call-site-ranges")
        self.assertEqual(ledger[0x3bfa110][0], "equal")
        self.assertTrue(mod.compare.closed_by_kept_build(self.target, 0x3bfa110, row[2], ledger))
        # A later kept build that closes one more window must not break the check either.
        va = int(rows[self.open_in_ledger(rows, ledger)][0], 16)
        closed = dict(ledger)
        closed[va] = ("equal", mod.compare.digest(self.target.frame(va)), "amend.py: control")
        mod.check(self.target, ledger=closed)

    def test_reopened_or_unproven_change_is_rejected(self):
        ledger, rows = mod.compare.ledger(), self.rows()
        i = self.open_in_ledger(rows, ledger)
        va = int(rows[i][0], 16)
        # Equal to open: a prior that was equal while the bulk ledger now holds an open verdict.
        bad = [list(r) for r in rows]
        bad[i][2] = "equal"
        with self.assertRaisesRegex(ValueError, "prior verdict changed"):
            mod.check(self.target, rows=bad)
        # Open to equal without a kept build, with a record that is not the node's, or open to another open verdict.
        good = mod.compare.digest(self.target.frame(va))
        for changed in (("equal", good, ""), ("equal", "0" * 16, "amend.py: control"),
                        ("call-site-ranges", ledger[va][1], "amend.py: control")):
            with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, "prior verdict changed"):
                mod.check(self.target, ledger=dict(ledger) | {va: changed})
        # A window that the bulk ledger closed must stay closed: 0x3bfa110 back to call-site-ranges with a
        # prior that says it was equal is rejected.
        bad = [list(r) for r in rows]
        j = next(n for n, r in enumerate(rows) if r[0] == "3bfa110")
        bad[j][2] = "equal"
        reopened = dict(ledger) | {0x3bfa110: ("call-site-ranges", ledger[0x3bfa110][1], ledger[0x3bfa110][2])}
        with self.assertRaisesRegex(ValueError, "prior verdict changed"):
            mod.check(self.target, rows=bad, ledger=reopened)


if __name__ == "__main__":
    unittest.main()
