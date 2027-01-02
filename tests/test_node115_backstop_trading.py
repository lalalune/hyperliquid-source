"""Replay what node #115's backstop liquidator trades, and show that wrong Rust sources fail the rows."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-backstop-trading"

WRONG = (  # (original, replacement)
    ("if !enabled {", "if false {"),
    ("OUT_OF_RANGE: u8 = 7", "OUT_OF_RANGE: u8 = 9"),
    ("NO_RESERVE: u8 = 9", "NO_RESERVE: u8 = 7"),
    ("shares_to_wei_ceil(position", "shares_to_wei_floor(position"),
    ("shares_to_wei_floor(position", "shares_to_wei_ceil(position"),
    (".min(reserve.balances[0])", ""),
    (".saturating_add(account.balance(token))", ""),
    ("borrowed.saturating_sub(at_hand)", "borrowed"),
    ("value(at_hand, token, reserve.oracle_px, false)", "value(at_hand, token, reserve.oracle_px, true)"),
    ("value(owed, token, reserve.oracle_px, true)", "value(owed, token, reserve.oracle_px, false)"),
    ("if needed > cash {", "if needed >= cash {"),
    ("if token != 0 && !missing", "if !missing"),
    (" && !missing.contains_key(&token)", ""),
    ("if needed != 0 {", "if true {"),
    ("account.withdraw(0).map_err(BackstopStop::Status)?;", ""),
    ("account.trade(token, true, account.balance(token))", "account.trade(token, true, 0)"),
    ("account.trade(token, false, amount)", "account.trade(token, true, amount)"),
)


def cargo_test(manifest, target, *options):
    return subprocess.run(
        ["cargo", "+1.95.0", "test", "--offline", "--locked", "--test", "backstop_trading", *options,
         "--manifest-path", str(manifest)],
        env=dict(os.environ, CARGO_TARGET_DIR=str(target)), capture_output=True, text=True)


class BackstopTrading(unittest.TestCase):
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
            module = crate / "src/backstop_trading.rs"
            source = module.read_text()
            for old, new in WRONG:
                with self.subTest(old=old, new=new):
                    self.assertEqual(source.count(old), 1)
                    module.write_text(source.replace(old, new))
                    run = cargo_test(crate / "Cargo.toml", target)
                    self.assertNotEqual(run.returncode, 0)
                    self.assertIn("test trades_match_the_target ... FAILED", run.stdout, run.stderr)


if __name__ == "__main__":
    unittest.main()
