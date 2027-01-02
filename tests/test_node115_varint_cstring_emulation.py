"""Replay node #115 varint-writer and CString rows, and show that wrong sources fail them."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-node115-varint-cstring-emulation"
WRITER = ROOT / "src/node115-varint-buffer-writer"
SCALAR = ROOT / "src/node115-octet-record-encoder/scalar"
CSTRING = ROOT / "src/node115-command-construction/cstring"

WRONG = [
    (WRITER, "src/lib.rs", "value < 251", "value < 250"),
    (WRITER, "src/lib.rs", "(252, 4)", "(253, 8)"),
    (WRITER, "src/lib.rs", "try_reserve(additional)", "try_reserve_exact(additional)"),
    (WRITER, "src/lib.rs", "    reserve(vector, 1, Error::PrefixGrowth)?;\n    vector.push(marker);\n"
     "    reserve(vector, width, Error::PayloadGrowth)?;\n",
     "    reserve(vector, 1 + width, Error::PayloadGrowth)?;\n    vector.push(marker);\n"),
    (CSTRING, "lib.rs", ".position(|b| *b == 0)", ".rposition(|b| *b == 0)"),
    (CSTRING, "lib.rs", ".checked_add(1)", ".checked_add(2)"),
    (CSTRING, "lib.rs", "    if let Some(position)", "    bytes.push(0);\n    if let Some(position)"),
]


# The three-block writer also calls write_u64, so each writer mutation
# must disagree with both sets of target rows.
EXPECTED_FAILURES = {
    WRITER: ("bytes_capacity_and_refusals_match_target_rows", "three_block_growth_boundaries"),
    CSTRING: ("conversion_matches_target_rows_at_every_alignment",),
}


def cargo_test(crate, target):
    return subprocess.run(
        ["cargo", "+1.95.0", "test", "--offline", "--locked", "--test", "target_emulation",
         "--manifest-path", str(crate / "Cargo.toml")],
        env=dict(os.environ, CARGO_TARGET_DIR=str(target)), capture_output=True, text=True)


class VarintCstringEmulation(unittest.TestCase):
    def test_rows_rederive_from_target(self):
        run = subprocess.run([sys.executable, str(PACKET / "verify.py")], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)

    def test_adapters_are_the_shared_sources(self):
        self.assertEqual((SCALAR / "lib.rs").read_bytes(), (WRITER / "src/lib.rs").read_bytes())
        self.assertEqual((CSTRING / "lib.rs").read_bytes(),
                         (ROOT / "src/node115-owned-cstring/src/lib.rs").read_bytes())

    @unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
    def test_sources_match_and_wrong_sources_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory)
            for crate in (WRITER, SCALAR, CSTRING):
                run = cargo_test(crate, scratch / "target")
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            for index, (crate, name, old, new) in enumerate(WRONG):
                with self.subTest(old=old, new=new):
                    copy = scratch / str(index)
                    shutil.copytree(crate, copy)
                    source = (copy / name).read_text(encoding='utf-8')
                    self.assertEqual(source.count(old), 1)
                    (copy / name).write_text(source.replace(old, new), encoding='utf-8')
                    run = cargo_test(copy, scratch / "target")
                    self.assertNotEqual(run.returncode, 0)
                    expected = EXPECTED_FAILURES[crate]
                    for test in expected:
                        self.assertIn(f"test {test} ... FAILED", run.stdout, run.stderr)
                    self.assertIn(f"test result: FAILED. 0 passed; {len(expected)} failed", run.stdout, run.stderr)


if __name__ == "__main__":
    unittest.main()
