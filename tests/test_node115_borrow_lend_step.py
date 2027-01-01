"""Replay the whole periodic borrow-lend step of node #115, and show that wrong Rust sources fail the rows."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-borrow-lend-step"

ROWS = "whole_steps_match_the_target"
WRONG = (  # (original, replacement)
    ("if !state.clock.due(now) {", "if !state.clock.due(now) && false {"),
    ("if !state.clock.due(now) {", "if !state.clock.due(now) || !state.liquidation.enabled {"),
    ("refresh_reserves(&mut state.reserves,", "refresh_reserves(&mut state.reserves.clone(),"),
    ("trade(state, &tokens, now, host)?;", ""),
    ("let balances = host.balances().clone();", "let balances = BTreeMap::new();"),
    ("    if !has_value(state, tokens)? {\n        state.liquidation.enabled = false;\n        return Ok(());",
     "    if false {\n        return Ok(());"),
    ("let enabled = state.liquidation.enabled;", "let enabled = true;"),
    ("Err(BackstopStop::Status(_)) => state.liquidation.enabled = false,", "Err(BackstopStop::Status(_)) => {}"),
    ("Err(BackstopStop::Status(_)) => state.liquidation.enabled = false,",
     "Err(BackstopStop::Status(_)) => {\n            state.liquidation.enabled = false;\n            return Ok(());\n        }"),
    ("    host.after_trading(state, tokens, now)?;\n", ""),
    ("            None,\n            self.tokens,", "            Some(1),\n            self.tokens,"),
    ("Ok(Some(amount)) => self.host.credit(token, amount),", "Ok(Some(_)) => {}"),
    ("interval_ms as f64 / 1000.0", "interval_ms as f64"),
    ("interval_ms as f64 / 1000.0", "interval_ms as f64 * 0.001"),
    ("self.host.trade(&request, self.state);", ""),
    ("liquidate_accounts(&market, &mut state.liquidation, host)", "liquidate_accounts(&market, &mut state.liquidation.clone(), host)"),
    ("    state.short = switches.short;\n", ""),
)


def cargo_test(manifest, target, *options):
    return subprocess.run(
        ["cargo", "+1.95.0", "test", "--offline", "--locked", "--test", "borrow_lend_step", *options,
         "--manifest-path", str(manifest)],
        env=dict(os.environ, CARGO_TARGET_DIR=str(target)), capture_output=True, text=True)


class BorrowLendStep(unittest.TestCase):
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
            module = crate / "src/borrow_lend_step.rs"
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
