"""Replay how node #115's backstop liquidator withdraws, and show that wrong Rust sources fail the rows."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-backstop-withdrawal"

VALUES, AMOUNTS = "account_values_match_the_target", "withdrawals_match_the_target"
WRONG = (  # (test that fails, original, replacement)
    (VALUES, "Some(_) => &mut sum.collateral", "Some(_) => &mut sum.borrowed"),
    (VALUES, "value(supplied, false)", "value(supplied, true)"),
    (VALUES, "value(borrowed, true)", "value(borrowed, false)"),
    (VALUES, "shares_to_wei_ceil(position.borrow", "shares_to_wei_floor(position.borrow"),
    (VALUES, "unweighted != Some(token)", "true"),
    (VALUES, "if ltv >= one / 2", "if ltv > one"),
    (VALUES, "(ltv + extra * one) / (extra + 1)", "ltv"),
    (VALUES, "(one + extra * ltv)", "(one + ltv)"),
    (AMOUNTS, "POOL_TOO_SMALL: u8 = 5", "POOL_TOO_SMALL: u8 = 6"),
    (AMOUNTS, "AMOUNT_NOT_MET: u8 = 12", "AMOUNT_NOT_MET: u8 = 5"),
    (AMOUNTS, "    account_value(positions, reserves, tokens, None)?;\n", ""),
    (AMOUNTS, "shares_to_wei_ceil(held, index)?.min", "shares_to_wei_floor(held, index)?.min"),
    (AMOUNTS, ".min(reserve.balances[0])", ""),
    (AMOUNTS, "scale_div_rounded(BOLE_MIN_LEG_NTL, scale, px, true)", "scale_div_rounded(BOLE_MIN_LEG_NTL, scale, px, false)"),
    (AMOUNTS, "if held <= wei_to_shares(amount, index, false)?", "if false"),
    (AMOUNTS, "if shares_to_wei_floor(left, index)? >= least", "if shares_to_wei_floor(left, index)? > least"),
    (AMOUNTS, "wei_to_shares(least, index, true)", "wei_to_shares(least, index, false)"),
    (AMOUNTS, "wei_to_shares(amount, index, true).map_err(code)?", "wei_to_shares(amount, index, false).map_err(code)?"),
    (AMOUNTS, "amount = shares_to_wei_floor(held, index)", "amount = shares_to_wei_ceil(held, index)"),
    (AMOUNTS, "(&mut after.balances[0], amount)", "(&mut after.balances[1], amount)"),
    (AMOUNTS, "position.supply.carried = ", "let _ = "),
    (AMOUNTS, "    shares_to_wei_floor(held, index).map_err(code)?;\n    let", "    let"),
    (AMOUNTS, "    accrue(&mut after, now, fee_rate);\n", ""),
    (AMOUNTS, "reserve.balances[0].saturating_add(reserve.balances[1])", "reserve.balances[0]"),
    (AMOUNTS, ".or_else(|_| part(0.99))", ""),
    (AMOUNTS, ".or_else(|_| part(0.9))", ""),
    (AMOUNTS, "    if amount == Some(0) {\n        return Ok(None);\n    }\n    let empty", "    let empty"),
    (AMOUNTS, "amount.is_some_and(|amount| amount != plan.amount)", "false"),
)


def cargo_test(manifest, target, *options):
    return subprocess.run(
        ["cargo", "+1.95.0", "test", "--offline", "--locked", "--test", "backstop_withdrawal", *options,
         "--manifest-path", str(manifest)],
        env=dict(os.environ, CARGO_TARGET_DIR=str(target)), capture_output=True, text=True)


class BackstopWithdrawal(unittest.TestCase):
    def test_rows_rederive_from_target(self):
        run = subprocess.run([sys.executable, str(PACKET / "verify.py")], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)

    @unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
    def test_source_matches_and_wrong_sources_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            # A copy of the crate beside links to the crates it depends on.
            areas = Path(directory) / "src"
            areas.mkdir()
            for area in (ROOT / "src").iterdir():
                if area.name != "exchange":
                    (areas / area.name).symlink_to(area)
            crate, target = areas / "exchange", Path(directory) / "target"
            shutil.copytree(ROOT / "src/exchange", crate, ignore=shutil.ignore_patterns("target"))
            for options in (("--release",), ()):
                run = cargo_test(crate / "Cargo.toml", target, *options)
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            module = crate / "src/backstop_withdrawal.rs"
            source = module.read_text(encoding='utf-8')
            for test, old, new in WRONG:
                with self.subTest(old=old, new=new):
                    self.assertEqual(source.count(old), 1)
                    module.write_text(source.replace(old, new), encoding='utf-8')
                    run = cargo_test(crate / "Cargo.toml", target)
                    self.assertNotEqual(run.returncode, 0)
                    self.assertIn("test %s ... FAILED" % test, run.stdout, run.stderr)


if __name__ == "__main__":
    unittest.main()
