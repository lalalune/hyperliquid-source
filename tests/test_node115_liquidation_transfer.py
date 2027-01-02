"""Replay how node #115 moves a liquidated account's shares, and show that wrong Rust sources fail the rows."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-liquidation-transfer"

ROWS = "transfers_match_the_target"
WRONG = (  # (original, replacement)
    ("users.entry(SYSTEM_USER)", "users.entry([0xba; 20])"),
    (".or_default().borrow, taken)", ".or_default().supply, taken)"),
    (".or_default().supply, taken)", ".or_default().borrow, taken)"),
    (".or_default().borrow = kept;", ".or_default().borrow = taken;"),
    (".or_default().supply = kept;", ".or_default().borrow = kept;"),
    ("= split.borrow {", "= split.borrow.filter(|split| split.kept.is_some()) {"),
    ("= split.supply {", "= split.supply.filter(|split| split.kept.is_none()) {"),
    ("*users.entry(*user).or_default() = left;", "users.entry(*user).or_default();"),
    ("*users.entry(*user).or_default() = left;", "if let Some(held) = users.get_mut(user) {\n        *held = left;\n    }"),
    ("    *users.entry(*user).or_default() = left;", "    if !plan.is_empty() {\n        users.insert(*user, left);\n    }"),
    ("leg.carried.saturating_add(taken.carried)", "leg.carried.wrapping_add(taken.carried)"),
    ("leg.shares.saturating_add(taken.shares)", "leg.shares.wrapping_add(taken.shares)"),
    ("leg.shares.saturating_add(taken.shares)", "taken.shares"),
)


def cargo_test(manifest, target, *options):
    return subprocess.run(
        ["cargo", "+1.95.0", "test", "--offline", "--locked", "--test", "liquidation_transfer", *options,
         "--manifest-path", str(manifest)],
        env=dict(os.environ, CARGO_TARGET_DIR=str(target)), capture_output=True, text=True)


class LiquidationTransfer(unittest.TestCase):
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
            module = crate / "src/liquidation_transfer.rs"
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
