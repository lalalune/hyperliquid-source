"""Replay node #115 backstop liquidator orders, and show that wrong Rust sources fail them."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-backstop-order"

WRONG = (  # (original, replacement)
    ("SELL_SLIPPAGE: f64 = 0.01", "SELL_SLIPPAGE: f64 = 0.005"),
    ("BUY_SLIPPAGE: f64 = 0.005", "BUY_SLIPPAGE: f64 = 0.01"),
    ("if row.quote != Token(0) {", "if false {"),
    (".round() as u64)", " as u64)"),
    ("market(pair).fixed_tick", "false"),
    (".saturating_add(u64::from(request.sell))", ""),
    ("(px / tick)", "px.div_ceil(tick)"),
    ("ticks.saturating_mul(tick).max(1)", "ticks.saturating_mul(tick)"),
    ("px = px.max(bounds.min_px);", ""),
    ("} else if bounds.max_px != 0 {", "} else {"),
    ("px = px.min(bounds.max_px);", "px = px.max(bounds.max_px);"),
    (".filter(|_| amount != 0)", ""),
    ("if sell && size == 0 {", "if size == 0 {"),
    ("if sell && size == 0 {", "if false {"),
    ("lots.min(MAX_BACKSTOP_VALUE / market.px)", "lots"),
)


def cargo_test(manifest, target, *options):
    return subprocess.run(
        ["cargo", "+1.95.0", "test", "--offline", "--locked", "--test", "backstop_order", *options,
         "--manifest-path", str(manifest)],
        env=dict(os.environ, CARGO_TARGET_DIR=str(target)), capture_output=True, text=True)


class BackstopOrder(unittest.TestCase):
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
            module = crate / "src/backstop_order.rs"
            source = module.read_text()
            for old, new in WRONG:
                with self.subTest(old=old, new=new):
                    self.assertEqual(source.count(old), 1)
                    module.write_text(source.replace(old, new))
                    run = cargo_test(crate / "Cargo.toml", target)
                    self.assertNotEqual(run.returncode, 0)
                    self.assertIn("test orders_match_the_target ... FAILED", run.stdout, run.stderr)


if __name__ == "__main__":
    unittest.main()
