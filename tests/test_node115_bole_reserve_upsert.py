"""Replay node #115 reserve-patch rows, and show that wrong Rust sources fail them."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-bole-reserve-upsert"
CRATE = ROOT / "src/node115-priority-three/element-builder"

WRONG = (  # (original, replacement, failing test)
    ("token == 0 || (is_quote_token", "(is_quote_token", "checks"),
    ("is_quote_token && has_min_oracle_px && !has_max_oracle_px", "is_quote_token && has_min_oracle_px", "checks"),
    ("!is_quote_token\n                && !borrows_allowed", "!borrows_allowed", "checks"),
    ("borrow.mint_cap > supply.mint_cap", "borrow.mint_cap >= supply.mint_cap", "checks"),
    ("(Change::Set(value), Change::Clear) => Some(value)", "(Change::Set(value), _) => Some(value)", "upserts"),
    ("Change::Keep => None,", "Change::Keep => Some(0),", "upserts"),
    ("            index: INDEX_SCALE,", "            index: 0,", "upserts"),
    ("        if let Some(curve) = patch.rate_curve {",
     "        self.oracle_px = patch.oracle_px;\n        if let Some(curve) = patch.rate_curve {", "upserts"),
    ("        if let Some(curve) = patch.rate_curve {",
     "        self.last_accrual = patch.now;\n        if let Some(curve) = patch.rate_curve {", "upserts"),
    ("cap < CAP_LIMIT", "cap <= CAP_LIMIT", "cap_limits"),
    ("            self.supply_user_mint_cap,\n        ]", "        ]", "cap_limits"),
)


def cargo_test(crate, target, *options):
    return subprocess.run(
        ["cargo", "+1.95.0", "test", "--offline", "--locked", "--test", "target_rows", *options,
         "--manifest-path", str(crate / "Cargo.toml")],
        env=dict(os.environ, CARGO_TARGET_DIR=str(target)), capture_output=True, text=True)


class BoleReserveUpsert(unittest.TestCase):
    def test_rows_rederive_from_target(self):
        run = subprocess.run([sys.executable, str(PACKET / "verify.py")], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)

    @unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
    def test_source_matches_and_wrong_sources_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory)
            for options in ((), ("--release",)):
                run = cargo_test(CRATE, scratch / "target", *options)
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            for index, (old, new, failing) in enumerate(WRONG):
                with self.subTest(old=old, new=new):
                    copy = scratch / str(index)
                    shutil.copytree(CRATE, copy, ignore=shutil.ignore_patterns("target"))
                    source = (copy / "src/lib.rs").read_text()
                    self.assertEqual(source.count(old), 1)
                    (copy / "src/lib.rs").write_text(source.replace(old, new))
                    # A shared target directory can retest the original source.
                    run = cargo_test(copy, scratch / ("target-%d" % index))
                    self.assertNotEqual(run.returncode, 0)
                    self.assertIn("test %s_match_the_target ... FAILED" % failing, run.stdout, run.stderr)


if __name__ == "__main__":
    unittest.main()
