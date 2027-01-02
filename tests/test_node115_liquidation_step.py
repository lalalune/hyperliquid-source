"""Replay the step in which node #115 liquidates borrow-lend accounts, and show that wrong Rust sources fail the rows."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-liquidation-step"

ROWS = "steps_match_the_target"
WRONG = (  # (original, replacement)
    ("*count = count.saturating_add(1);", "*count = count.wrapping_add(1);"),
    ("for counts in [&mut self.total, own] {", "for counts in [own] {"),
    ("if part {\n            &mut self.part", "if !part {\n            &mut self.part"),
    ("if !perps && risk == Ok(None) {", "if risk == Ok(None) {"),
    ("if !perps && risk == Ok(None) {", "if false {"),
    ("self.host.cancel_orders(user, &mut self.state.accounts);", ""),
    ("        risk?;\n", ""),
    ("let risk = self.risk(user)?;", "let risk = risk?;"),
    ("Ok(if !perps && risk.is_none() {", "Ok(if risk.is_none() {"),
    ("counts.outcomes(scanned).healthy", "counts.outcomes(scanned).recovered"),
    ("counts.outcomes(scanned).recovered", "counts.outcomes(!scanned).recovered"),
    ("counts.outcomes(scanned).confirmed", "counts.outcomes(planned).confirmed"),
    ("counts.outcomes(planned).planned", "counts.outcomes(scanned).planned"),
    ("Ok(Some(planned))", "Ok(Some(scanned))"),
    ("state.refused.insert(*user);", ""),
    ("if !trades.is_empty() {", "if true {"),
    ("if self.risk(user)?.is_some() && checked {", "if self.risk(user)?.is_some() {"),
    ("if self.risk(user)?.is_some() && checked {", "if checked {"),
    ("counts.outcomes(part).remained", "counts.outcomes(!part).remained"),
    ("plans.push((user, plan, part, checked));", "self.carry_out(&user, &plan, part, checked)?;"),
    ("if !state.enabled {", "if false {"),
    ("            state.enabled = false;\n", ""),
)


def cargo_test(manifest, target, *options):
    return subprocess.run(
        ["cargo", "+1.95.0", "test", "--offline", "--locked", "--test", "liquidation_step", *options,
         "--manifest-path", str(manifest)],
        env=dict(os.environ, CARGO_TARGET_DIR=str(target)), capture_output=True, text=True)


class LiquidationStep(unittest.TestCase):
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
            module = crate / "src/liquidation_step.rs"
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
