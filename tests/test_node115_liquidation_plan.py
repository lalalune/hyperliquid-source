"""Replay how node #115 plans the liquidation of a borrow-lend account, and show that wrong Rust sources fail the rows."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-liquidation-plan"

ROWS = "plans_match_the_target"
WRONG = (  # (original, replacement)
    ("*user == SYSTEM_USER", "false"),
    ("if borrowed < LEAST_PLANNED_DEBT", "if borrowed <= LEAST_PLANNED_DEBT"),
    ("TAKEN_PART: f64 = 0.2", "TAKEN_PART: f64 = 0.25"),
    ("held.supply.shares);", "held.borrow.shares);"),
    ("balance(token).saturating_add(", "0_u64.max("),
    ("held.saturating_add(taken)", "held"),
    ("held.saturating_add(taken)", "held.wrapping_add(taken)"),
    ("value < cap)", "value > cap)"),
    ("filter(|_| position.supply.shares != 0)", "filter(|_| true)"),
    ("weight(ltv, 2)", "weight(ltv, 1)"),
    ("HAIRCUT_PART: u64 = 99", "HAIRCUT_PART: u64 = 98"),
    ("shares_to_wei_ceil(distance, HAIRCUT_PART)", "shares_to_wei_floor(distance, HAIRCUT_PART)"),
    ("haircut >= LEAST_HAIRCUT)", "true)"),
    (".max(LEAST_HAIRCUT)", ""),
    ("value.saturating_sub(1)", "value"),
    ("market.value(token, wei, true)?));", "market.value(token, wei, false)?));"),
    ("debts.sort_by_key(|&(_, _, value)| value);", ""),
    ("debts.sort_by_key(|&(_, _, value)| value);", "debts.sort_by_key(|&(token, _, value)| (value, u64::MAX - token));"),
    ("if at != last {", "if at <= last {"),
    ("if amount == 0 {", "if false {"),
    ("if amount > MOST_REPAID {", "if amount >= MOST_REPAID {"),
    (".min(debt.shares);", ";"),
    ("carried.div_ceil(u128::from(debt.shares))", "(carried / u128::from(debt.shares))"),
    ("MOST_DEBT_TAKEN: f64 = 0.995", "MOST_DEBT_TAKEN: f64 = 0.99"),
    ("if debt > (supply", "if debt >= (supply"),
    ("if reserve.ltv.is_none() {", "if reserve.ltv.is_none() && position.supply != Leg::default() {"),
    ("debts.push((token, shares_to_wei_floor(taken.shares, index)?));", "debts.push((token, wei));"),
    ("carried: wei,", "carried: taken.carried,"),
    ("filter(|kept| *kept != Leg::default())", "filter(|kept| kept.carried != 0)"),
)


def cargo_test(manifest, target, *options):
    return subprocess.run(
        ["cargo", "+1.95.0", "test", "--offline", "--locked", "--test", "liquidation_plan", *options,
         "--manifest-path", str(manifest)],
        env=dict(os.environ, CARGO_TARGET_DIR=str(target)), capture_output=True, text=True)


class LiquidationPlan(unittest.TestCase):
    def test_rows_rederive_from_target(self):
        run = subprocess.run([sys.executable, str(PACKET / "verify.py")], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)

    @unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
    def test_source_matches_and_wrong_sources_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            # A copy of the crate beside links to the crates it depends on.
            areas = Path(directory) / "src"
            areas.mkdir()
            for area in sorted((ROOT / "src").iterdir()):
                if area.name != "exchange":
                    (areas / area.name).symlink_to(area)
            crate, target = areas / "exchange", Path(directory) / "target"
            shutil.copytree(ROOT / "src/exchange", crate, ignore=shutil.ignore_patterns("target"))
            for options in (("--release",), ()):
                run = cargo_test(crate / "Cargo.toml", target, *options)
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            module = crate / "src/liquidation_plan.rs"
            source = module.read_text()
            for old, new in WRONG:
                with self.subTest(old=old, new=new):
                    self.assertEqual(source.count(old), 1)
                    module.write_text(source.replace(old, new))
                    run = cargo_test(crate / "Cargo.toml", target)
                    self.assertNotEqual(run.returncode, 0)
                    self.assertIn("test %s ... FAILED" % ROWS, run.stdout, run.stderr)


if __name__ == "__main__":
    unittest.main()
