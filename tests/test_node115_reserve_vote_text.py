"""Replay node #115 reserve-vote rows, and show that wrong Rust sources fail them."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-reserve-vote-text"

WRONG = (  # (original, replacement, failing test)
    ("text.len() > MAX_NUMBER_LEN", "text.len() >= MAX_NUMBER_LEN", "bounds"),
    ("if token != 0 {", "if token != u64::MAX {", "bounds"),
    ("row.quote == Token(0)", "row.base == Token(token)", "bounds"),
    ("scale_nonzero_w2(value, digits)", "scale_nonzero_w2(value, digits + 1)", "bounds"),
    ("ScalerMode::Exact, 14", "ScalerMode::RoundHalfEven, 14", "votes"),
    ("ltv @ MIN_LTV..=BOLE_SCALE", "ltv @ 1..=BOLE_SCALE", "votes"),
    ("ltv @ MIN_LTV..=BOLE_SCALE", "ltv @ MIN_LTV..BOLE_SCALE", "votes"),
    ("optimal_utilization > BOLE_SCALE || ", "", "votes"),
    ("base_rate > kink_rate", "base_rate >= kink_rate", "votes"),
    ("let [base_rate, max_rate, kink_rate,", "let [base_rate, kink_rate, max_rate,", "votes"),
    ("None => self.meta.usdc_wei_per_base_sz(Token(token)),", "None => Ok(0),", "votes"),
    ("patch.min_oracle_px = bound(self.min_oracle_px)?;\n        patch.max_oracle_px = bound(self.max_oracle_px)?;",
     "patch.max_oracle_px = bound(self.max_oracle_px)?;\n        patch.min_oracle_px = bound(self.min_oracle_px)?;", "votes"),
    ("if !patch.caps_in_range() {", "if false {", "votes"),
)


def cargo_test(manifest, target, *options):
    return subprocess.run(
        ["cargo", "+1.95.0", "test", "--offline", "--locked", "--test", "reserve_vote", *options,
         "--manifest-path", str(manifest)],
        env=dict(os.environ, CARGO_TARGET_DIR=str(target)), capture_output=True, text=True)


class ReserveVoteText(unittest.TestCase):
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
            module = crate / "src/reserve_vote.rs"
            source = module.read_text()
            for old, new, failing in WRONG:
                with self.subTest(old=old, new=new):
                    self.assertEqual(source.count(old), 1)
                    module.write_text(source.replace(old, new))
                    run = cargo_test(crate / "Cargo.toml", target)
                    self.assertNotEqual(run.returncode, 0)
                    self.assertIn("test %s_match_the_target ... FAILED" % failing, run.stdout, run.stderr)


if __name__ == "__main__":
    unittest.main()
