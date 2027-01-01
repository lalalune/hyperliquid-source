"""Replay how the backstop liquidator of node #115 repays and supplies, and show that wrong Rust sources fail the rows."""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-backstop-repayment"

WORKERS = 4
TESTS = ("--test", "backstop_repayment", "--test", "borrow_lend_step")
WRONG = (  # (module, the test that has to fail, the (original, replacement) pairs)
    ("backstop_repayment.rs", "passes_match_the_target", (
        ("if !self.enabled {", "if false {"),
        ("SWITCHED_OFF: u8 = 10", "SWITCHED_OFF: u8 = 11"),
        ("NOT_POSSIBLE: u8 = 12", "NOT_POSSIBLE: u8 = 13"),
        ("for deposit in [Deposit::Repay, Deposit::Supply]", "for deposit in [Deposit::Supply, Deposit::Repay]"),
        ("self.position(token).borrow.shares != 0", "false"),
        ("wallet.count_move(token);", ""),
        ("(side.mint_cap, side.total_shares)", "(u64::MAX / 2, side.total_shares)"),
        ("(side.user_mint_cap, held)", "(u64::MAX / 2, held)"),
        ("(side.user_mint_cap, held)", "(side.user_mint_cap, 0)"),
        ("wei_to_shares(cap, side.index, false)", "wei_to_shares(cap, side.index, true)"),
        (">= least;", "> least;"),
        ("if enough { amount } else { 0 }", "amount"),
        ("leave_least(position.borrow.shares, index, available, least)", "leave_least(position.borrow.shares, index, available, 0)"),
        ("let mut shares = wei_to_shares(amount, index, false)?;", "let mut shares = wei_to_shares(amount, index, true)?;"),
        ("if held <= shares {", "if held < shares {"),
        ("amount = shares_to_wei_ceil(held, index)?;", "amount = shares_to_wei_floor(held, index)?;"),
        ("side.total_shares.checked_sub(shares)", "Some(side.total_shares.saturating_sub(shares))"),
        ("u128::from(leg.carried) * u128::from(leg.shares) / u128::from(held)", "u128::from(leg.carried)"),
        ("leg.carried.saturating_add(amount)", "leg.carried.saturating_add(shares)"),
        ("leg.carried.saturating_add(amount)", "leg.carried.wrapping_add(amount)"),
        ("after.balances[0].saturating_add(amount)", "after.balances[0]"),
        ("refused => return Err(Status(refused as u8)),", "_ => {}"),
        ("accrue(&mut after, now, fee_rate);", ""),
        ("!= Some(amount) {", "== None {"),
        ("part(0.99)", "part(0.98)"),
        ("part(0.9)", "part(0.8)"),
        ("protocol_equity(&after)? < equity", "false"),
        ("        self.check_value()?;\n", ""),
        ("        self.check_value()\n", "        Ok(())\n"),
        ("wallet.debit(token, plan.amount);", ""),
    )),
    ("backstop_withdrawal.rs", "passes_match_the_target", (
        ("if held <= wei_to_shares(amount, index, false)? {", "if held < wei_to_shares(amount, index, false)? {"),
        ("shares_to_wei_floor(left, index)? >= least", "shares_to_wei_floor(left, index)? > least"),
    )),
    ("borrow_lend_step.rs", "joined_steps_match_the_target", (
        ("pool.deposit_all(wallet).map_err(StepFault::Mark)?;", ""),
        ("enabled: self.liquidation.enabled,", "enabled: true,"),
    )),
)


def cargo_test(manifest, target, *options):
    return subprocess.run(
        ["cargo", "+1.95.0", "test", "--offline", "--locked", *TESTS, *options,
         "--manifest-path", str(manifest)],
        env=dict(os.environ, CARGO_TARGET_DIR=str(target), CARGO_INCREMENTAL="1", CARGO_PROFILE_DEV_DEBUG="0"), capture_output=True, text=True)


class BackstopRepayment(unittest.TestCase):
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
            # Each worker has its own copy of the crate and of the built dependencies.
            jobs = [(name, rows, old, new) for name, rows, wrong in WRONG for old, new in wrong]
            with ThreadPoolExecutor(WORKERS) as pool:
                shares = [pool.submit(self.wrong_sources, crate, target, at, jobs[at::WORKERS]) for at in range(WORKERS)]
                found = [row for share in shares for row in share.result()]
        self.assertEqual(len(found), len(jobs))
        for (name, rows, old, new), count, run in found:
            with self.subTest(module=name, old=old, new=new):
                self.assertEqual(count, 1)
                self.assertNotEqual(run.returncode, 0)
                self.assertIn("test %s ... FAILED" % rows, run.stdout, run.stderr)

    @staticmethod
    def wrong_sources(original, built, at, jobs):
        crate = original.with_name("exchange-%d" % at)
        target = built.with_name("target-%d" % at)
        shutil.copytree(original, crate)
        shutil.copytree(built / "debug", target / "debug")  # copies keep their times
        found = []
        for name, rows, old, new in jobs:
            module = crate / "src" / name
            source = module.read_text()
            module.write_text(source.replace(old, new))
            run = cargo_test(crate / "Cargo.toml", target, "--no-fail-fast")
            module.write_text(source)
            found.append(((name, rows, old, new), source.count(old), run))
        return found


if __name__ == "__main__":
    unittest.main()
