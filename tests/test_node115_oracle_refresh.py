"""Replay how node #115 sets the prices of borrow-lend reserves, and show that wrong Rust sources fail the rows."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-oracle-refresh"

ROWS, DUE = "refreshes_match_the_target", "due_steps_match_the_target"
WRONG = (  # (original, replacement, the test that fails)
    ("current > self.last", "current != self.last", DUE),
    ("            self.last = current;\n", "", DUE),
    ("(Local, 3) | (Mainnet, 197)", "(Local | Testnet, 3) | (Mainnet, 197)", ROWS),
    ("Listing::Perp(125)", "Listing::Perp(135)", ROWS),
    ("1204 | 1435 | 1503", "1204 | 1503", ROWS),
    ("(Mainnet, 268 | 360)", "(Mainnet, 268)", ROWS),
    ("sorted[middle - 1].midpoint(sorted[middle])", "sorted[middle]", ROWS),
    ("if low != 0 && change(px, low) < 0.0 {", "if low != 0 && px < low {", ROWS),
    ("if high != 0 && change(px, high) > 0.0 {", "if change(px, high) > 0.0 {", ROWS),
    ("if high != 0 && change(px, high) > 0.0 {", "if high != 0 && px > high {", ROWS),
    ("ScalerMode::RoundHalfEven", "ScalerMode::Exact", ROWS),
    (".filter(|px| *px != 0)", "", ROWS),
    (".filter(|_| self.perps.pdi == Pdi(0))", "", ROWS),
    ('"HYPE" | "PURR" => 1.0', '"HYPE" => 1.0', ROWS),
    ("_ => self.usdt_usdc_px,", "_ => 1.0,", ROWS),
    ("px(prices.mark)?", "px(prices.oracle)?", ROWS),
    ("px(prices.oracle)? * factor", "px(prices.oracle)?", ROWS),
    ("self.native_token == Some(token)", "false", ROWS),
    ("self.native_px * self.usdt_usdc_px", "self.native_px", ROWS),
    ("Listing::SpotOnly => 1,", "Listing::SpotOnly => 3,", ROWS),
    ("samples.sort_unstable();", "", ROWS),
    ("self.chain != ChainSelector::Testnet && ", "", ROWS),
    ("ratio.is_finite() && ratio <= 1.01", "ratio.is_finite() && ratio < 1.01", ROWS),
    ("!(ratio.is_finite() && ratio <= 1.01)", "ratio > 1.01", ROWS),
    ("accrue(reserve, now, fee_rate);", "", ROWS),
    ("        if token == 0 {\n            continue;\n        }\n", "", ROWS),
    ("if px != 0 {", "if findings.is_empty() {", ROWS),
    ("reserve.oracle_px = bounded(px, reserve);", "reserve.oracle_px = px;", ROWS),
)


def cargo_test(manifest, target, *options):
    return subprocess.run(
        ["cargo", "+1.95.0", "test", "--offline", "--locked", "--test", "oracle_refresh", *options,
         "--manifest-path", str(manifest)],
        env=dict(os.environ, CARGO_TARGET_DIR=str(target)), capture_output=True, text=True)


class OracleRefresh(unittest.TestCase):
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
            module = crate / "src/oracle_refresh.rs"
            source = module.read_text()
            for old, new, name in WRONG:
                with self.subTest(old=old, new=new):
                    self.assertEqual(source.count(old), 1)
                    module.write_text(source.replace(old, new))
                    run = cargo_test(crate / "Cargo.toml", target)
                    self.assertNotEqual(run.returncode, 0)
                    self.assertIn("test %s ... FAILED" % name, run.stdout, run.stderr)


if __name__ == "__main__":
    unittest.main()
