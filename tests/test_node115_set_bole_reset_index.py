"""Replay node #115 SetBole index reset rows, and show that wrong Rust sources fail them."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-set-bole-reset-index"

WRONG = (  # (original, replacement)
    ("Side::Borrow => shares_to_wei_ceil(position", "Side::Borrow => shares_to_wei_floor(position"),
    ("Side::Supply => shares_to_wei_floor(position", "Side::Supply => shares_to_wei_ceil(position"),
    ("Side::Borrow => &mut reserve.borrow_state", "Side::Borrow => &mut reserve.supply_state"),
    ("let mut total = 0_u64;", "let mut total = state.total_shares;"),
    ("total.checked_add(balance).ok_or(ResetIndexError::Total)?", "total.saturating_add(balance)"),
    ("state.index = BOLE_SCALE;", "state.index += 0;"),
    ("Side::Supply => position.supply.shares = balance", "Side::Supply => position.supply.carried = balance"),
    ("ResetIndexError::NoReserve => SetBoleError::NoReserve,",
     "ResetIndexError::NoReserve => SetBoleError::Vote(ReserveVoteError::Rejected),"),
)


def cargo_test(manifest, target, *options):
    return subprocess.run(
        ["cargo", "+1.95.0", "test", "--offline", "--locked", "--test", "set_bole_reset_index", *options,
         "--manifest-path", str(manifest)],
        env=dict(os.environ, CARGO_TARGET_DIR=str(target)), capture_output=True, text=True)


class SetBoleResetIndex(unittest.TestCase):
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
                    self.assertIn("test resets_match_the_target ... FAILED", run.stdout, run.stderr)


if __name__ == "__main__":
    unittest.main()
