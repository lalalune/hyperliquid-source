"""Replay the trades that node #115 makes from a borrow-lend liquidation, and show that wrong Rust sources fail the rows."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-liquidation-trades"

ROWS = "trades_match_the_target"
WRONG = (  # (original, replacement)
    ("&plan.debts, true", "&plan.debts, false"),
    ("&plan.supplies, false", "&plan.supplies, true"),
    ("total.saturating_add(value)", "total.wrapping_add(value)"),
    ("if supplies == 0 {", "if false {"),
    ("debts as f64 / supplies as f64", "supplies as f64 / debts as f64"),
    ("let debts = self.value(&plan.debts, true)?;", "let debts = self.value(&plan.debts, true)?.or(Some(0));"),
    ("shares_to_wei_floor(seizure.leg.shares, index).ok()?", "shares_to_wei_floor(seizure.leg.shares, index).unwrap_or(0)"),
    ("self.reserves.get(token)?.supply_state.index", "self.reserves.get(token)?.borrow_state.index"),
    ("seizure.leg.shares", "seizure.leg.carried"),
    ("if token == 0 {", "if false {"),
    ("if row.quote != Token(0) {", "if false {"),
    ("part - 1.0 + 1.0", "part"),
    (".round()", ".floor()"),
    ("if px == f64::INFINITY { 0.0 } else { px }", "px"),
    ("(px as u64).max(1)", "(px as u64).max(2)"),
    ("order.saturating_add(1)", "order.wrapping_add(1)"),
    ("self.token(row.base.0)?.wei_per_sz()?", "self.token(token)?.wei_per_sz()?"),
    ("u64 = 1_000_000_000_000_000_000;", "u64 = 1_000_000_000_000_000_001;"),
    ("lots.min(MOST_TRADED / px)", "lots"),
)


def cargo_test(manifest, target, *options):
    return subprocess.run(
        ["cargo", "+1.95.0", "test", "--offline", "--locked", "--test", "liquidation_trades", *options,
         "--manifest-path", str(manifest)],
        env=dict(os.environ, CARGO_TARGET_DIR=str(target)), capture_output=True, text=True)


class LiquidationTrades(unittest.TestCase):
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
            module = crate / "src/liquidation_trades.rs"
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
