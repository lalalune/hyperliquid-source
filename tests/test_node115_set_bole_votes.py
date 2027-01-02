"""Replay node #115 SetBole setting rows, and show that wrong Rust sources fail them."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-set-bole-votes"

WRONG = (  # (original, replacement, failing test)
    ("if value < CAP_LIMIT {", "if value <= CAP_LIMIT {", "votes"),
    ("(self.account_maxima[0], first_maximum),\n            (self.account_maxima[1], second_maximum),",
     "(self.account_maxima[1], second_maximum),\n            (self.account_maxima[0], first_maximum),", "votes"),
    ("let [user_maximum, global_maximum] =", "let [global_maximum, user_maximum] =", "votes"),
    ("settings.amount_790 = amount(value)?", "settings.amount_798 = amount(value)?", "votes"),
    ("if value > BOLE_SCALE {", "if value >= BOLE_SCALE {", "votes"),
    ("spot.price_bound(token, text)", "spot.reserve_bound(token + 1, text)", "votes"),
    ("return Err(SetBoleError::NoReserve);\n                }\n                let bound",
     "}\n                let bound", "votes"),
    ("Some(0) => Change::Clear,\n", "", "votes"),
    ("if max_px != 0 && max_px < min_px {", "if max_px < min_px {", "liquidator_tokens"),
    ("if max_px != 0 && max_px < min_px {", "if max_px != 0 && max_px <= min_px {", "liquidator_tokens"),
    ("let row = tokens.entry(token).or_default();\n",
     "let mut spare = tokens.get(&token).copied().unwrap_or_default();\n    let row = &mut spare;\n", "liquidator_tokens"),
)


def cargo_test(manifest, target, *options):
    return subprocess.run(
        ["cargo", "+1.95.0", "test", "--offline", "--locked", "--test", "set_bole", *options,
         "--manifest-path", str(manifest)],
        env=dict(os.environ, CARGO_TARGET_DIR=str(target)), capture_output=True, text=True)


class SetBoleVotes(unittest.TestCase):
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
            for old, new, failing in WRONG:
                with self.subTest(old=old, new=new):
                    self.assertEqual(source.count(old), 1)
                    module.write_text(source.replace(old, new))
                    run = cargo_test(crate / "Cargo.toml", target)
                    self.assertNotEqual(run.returncode, 0)
                    self.assertIn("test %s_match_the_target ... FAILED" % failing, run.stdout, run.stderr)


if __name__ == "__main__":
    unittest.main()
