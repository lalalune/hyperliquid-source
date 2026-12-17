"""Replay node #115 vault equity rows, and show that wrong child walks fail them."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-vault-equity-walk"
WALK = "for &child in child_vaults {"
WRONG = [
    # Count distinct children only and skip the parent, as proposed in #11178.
    (WALK, "let mut seen = std::collections::BTreeSet::from([vault]);\n"
     "        for &child in child_vaults.iter().filter(|child| seen.insert(**child)) {"),
    (WALK, "for &child in child_vaults.iter().filter(|child| **child != vault) {"),
    (WALK, "for &child in child_vaults.iter().rev() {"),
    ("    if vault_tag == 2 {\n        for &child", "    if vault_tag >= 2 {\n        for &child"),
    ("sat_add_i64(total, equity_of(child))", "total.overflowing_add(equity_of(child))"),
]


def cargo_test(root):
    return subprocess.run(
        ["cargo", "+1.95.0", "test", "--offline", "--locked", "--test", "equity_walk_115",
         "--manifest-path", str(root / "src/vaults/Cargo.toml")],
        env=dict(os.environ, CARGO_TARGET_DIR=str(root / "target")), capture_output=True, text=True)


class VaultEquityWalk(unittest.TestCase):
    def test_rows_rederive_from_target(self):
        run = subprocess.run([sys.executable, str(PACKET / "verify.py")], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)

    @unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
    def test_source_matches_and_wrong_walks_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ignore = shutil.ignore_patterns("target")
            shutil.copytree(ROOT / "src/vaults", root / "src/vaults", ignore=ignore)
            for crate in [*ROOT.glob("src/node115-vault-*"), ROOT / "src/node115-sponge-permutation"]:
                shutil.copytree(crate, root / "src" / crate.name, ignore=ignore)
            lifecycle = root / "src/vaults/src/lifecycle.rs"
            source = lifecycle.read_text()
            run = cargo_test(root)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            for old, new in WRONG:
                with self.subTest(new=new):
                    self.assertEqual(source.count(old), 1)
                    lifecycle.write_text(source.replace(old, new))
                    run = cargo_test(root)
                    self.assertNotEqual(run.returncode, 0)
                    self.assertIn("test result: FAILED. 0 passed; 1 failed", run.stdout, run.stderr)


if __name__ == "__main__":
    unittest.main()
