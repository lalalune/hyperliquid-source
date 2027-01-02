"""Replay node #115 SetBole time-constant, testnet-action and order-size rows, and show that wrong Rust sources fail them."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-set-bole-testnet-action"

WRONG = (  # (original, replacement, failing test)
    ("if text.len() > MAX_NUMBER_LEN {", "if false {", "time_constants"),
    ("if value < 0.0 {", "if value <= 0.0 {", "time_constants"),
    ("if value < 0.0 {", "if false {", "time_constants"),
    ("settings.time_constant = text.map(time_constant).transpose()?;",
     "if let Some(text) = text { settings.time_constant = Some(time_constant(text)?); }", "time_constants"),
    ("pub const MAINNET: u8 = 3;", "pub const MAINNET: u8 = 2;", "testnet_actions"),
    ("if value.mantissa == 0 {", "if false {", "testnet_actions"),
    ("ScalerMode::Exact, row.wei_decimals", "ScalerMode::Exact, row.sz_decimals", "testnet_actions"),
    ("constant >= interval_s", "constant > interval_s", "backstop_order_sizes"),
    (".min(1.0)", "", "backstop_order_sizes"),
    ("x * x * 0.5", "x * x", "backstop_order_sizes"),
    ("50_000_000_000_000;", "50_000_000_000_001;", "backstop_order_sizes"),
    (".div_ceil(px.get())", " / px", "backstop_order_sizes"),
    ("Some(capped.max(least))", "Some(least.max(capped).min(size))", "backstop_order_sizes"),
)


def cargo_test(manifest, target, *options):
    return subprocess.run(
        ["cargo", "+1.95.0", "test", "--offline", "--locked", "--test", "set_bole", *options,
         "--manifest-path", str(manifest)],
        env=dict(os.environ, CARGO_TARGET_DIR=str(target)), capture_output=True, text=True)


class SetBoleTestnetAction(unittest.TestCase):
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
            for old, new, test in WRONG:
                with self.subTest(old=old, new=new):
                    self.assertEqual(source.count(old), 1)
                    module.write_text(source.replace(old, new))
                    run = cargo_test(crate / "Cargo.toml", target)
                    self.assertNotEqual(run.returncode, 0)
                    self.assertIn("test %s_match_the_target ... FAILED" % test, run.stdout, run.stderr)


if __name__ == "__main__":
    unittest.main()
