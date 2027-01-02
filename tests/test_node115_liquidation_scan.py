"""Replay how node #115 finds accounts to liquidate, and show that wrong Rust sources fail the rows."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-liquidation-scan"

SCANS, MARKS = "scans_match_the_target", "marks_match_the_target"
WRONG = (  # (test that fails, original, replacement)
    (SCANS, "LEAST_PLANNED_DEBT: u64 = 1_000_000", "LEAST_PLANNED_DEBT: u64 = 1_000_001"),
    (SCANS, "let [_, start, full] = value.weighted", "let [start, _, full] = value.weighted"),
    (SCANS, "let [_, start, full] = value.weighted", "let [_, start, _] = value.weighted;\n    let full = value.collateral"),
    (SCANS, "if value.borrowed > full", "if value.borrowed >= full"),
    (SCANS, "        Some(false)\n", "        Some(value.borrowed >= LEAST_PLANNED_DEBT)\n"),
    (SCANS, "(value.borrowed > start)", "(value.borrowed >= start)"),
    (SCANS, "value.borrowed >= LEAST_PLANNED_DEBT", "value.borrowed > LEAST_PLANNED_DEBT"),
    (SCANS, ".filter(|_| user != SYSTEM_USER)", ""),
    (SCANS, "failed = failed.or(Some(stop))", "failed = Some(stop)"),
    (SCANS, "Err(stop @ WithdrawStop::Fault(_)) => return Err(stop),\n", ""),
    (SCANS, "Err(stop @ WithdrawStop::Fault(_))", "Err(stop)"),
    (MARKS, "            switches.enabled = false;\n", ""),
    (MARKS, "            return Ok(());\n", "            switches.short = false;\n            return Ok(());\n"),
    (MARKS, "margin.saturating_add(signed(value.other)?)", "margin"),
    (MARKS, "margin.saturating_add(signed(value.other)?)", "margin.wrapping_add(signed(value.other)?)"),
    (MARKS, "signed(value.collateral)?", "value.collateral as i64"),
    (MARKS, "let limit = signed(limit)?", "let limit = limit as i64"),
    (MARKS, "if missing > limit", "if missing >= limit"),
    (MARKS, "missing <= (limit", "missing < (limit"),
    (MARKS, "limit as f64 * 0.8", "limit as f64 * 0.81"),
    (MARKS, "(limit as f64 * 0.8) as i64", "limit / 5 * 4"),
    (MARKS, "else if missing <= (limit as f64 * 0.8) as i64", "else"),
)


def cargo_test(manifest, target, *options):
    return subprocess.run(
        ["cargo", "+1.95.0", "test", "--offline", "--locked", "--test", "liquidation_scan", *options,
         "--manifest-path", str(manifest)],
        env=dict(os.environ, CARGO_TARGET_DIR=str(target)), capture_output=True, text=True)


class LiquidationScan(unittest.TestCase):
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
            module = crate / "src/liquidation_scan.rs"
            source = module.read_text()
            for test, old, new in WRONG:
                with self.subTest(old=old, new=new):
                    self.assertEqual(source.count(old), 1)
                    module.write_text(source.replace(old, new))
                    run = cargo_test(crate / "Cargo.toml", target)
                    self.assertNotEqual(run.returncode, 0)
                    self.assertIn("test %s ... FAILED" % test, run.stdout, run.stderr)


if __name__ == "__main__":
    unittest.main()
