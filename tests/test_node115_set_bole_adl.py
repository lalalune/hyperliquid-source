"""Replay node #115 SetBole write-off rows, and show that wrong Rust sources fail them."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-set-bole-adl"

WRONG = (  # (original, replacement)
    ("[0xbb; 20]", "[0xba; 20]"),
    ("BOLE_SCALE / 2;", "BOLE_SCALE / 2 + 1;"),
    ("let shares = ratio(amount, BOLE_SCALE, index).ok_or(Rejected)?;",
     "let shares = ratio(amount, BOLE_SCALE, index).unwrap_or(u64::MAX);"),
    ("if shares < held {", "if true {"),
    ("(held, owed.map_err(|_| Rejected)?)", "(held, amount)"),
    ("*cash = cash.saturating_add(amount);", "*cash = cash.checked_add(amount).ok_or(Rejected)?;"),
    ("ratio(position.borrow.carried, remaining, held).ok_or(Rejected)?", "position.borrow.carried"),
    (".checked_next_multiple_of(u128::from(supply.total_shares))\n        .ok_or(Rejected)?",
     ".checked_add(0)\n        .filter(|_| supply.total_shares != 0)\n        .ok_or(Rejected)?"),
    ("return Err(WriteOffError::IndexTooLow);", "return Err(Rejected);"),
    ("after.balances[0] = after.balances[0].checked_sub(amount).ok_or(Rejected)?;", ""),
    (".map_err(|_| ReserveVoteError::Rejected)?;\n                }", ".unwrap_or(());\n                }"),
)


def cargo_test(manifest, target, *options):
    return subprocess.run(
        ["cargo", "+1.95.0", "test", "--offline", "--locked", "--test", "set_bole_reset_index", *options,
         "--manifest-path", str(manifest)],
        env=dict(os.environ, CARGO_TARGET_DIR=str(target)), capture_output=True, text=True)


class SetBoleWriteOff(unittest.TestCase):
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
            module = crate / "src/set_bole.rs"
            source = module.read_text()
            for old, new in WRONG:
                with self.subTest(old=old, new=new):
                    self.assertEqual(source.count(old), 1)
                    module.write_text(source.replace(old, new))
                    run = cargo_test(crate / "Cargo.toml", target)
                    self.assertNotEqual(run.returncode, 0)
                    self.assertIn("test write_offs_match_the_target ... FAILED", run.stdout, run.stderr)


if __name__ == "__main__":
    unittest.main()
