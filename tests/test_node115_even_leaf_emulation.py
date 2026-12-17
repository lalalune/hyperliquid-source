"""Replay rows interpreted from four node #115 leaves, and show that wrong sources fail them."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-even-leaf-emulation"
WRONG = [
    ("two-span-projection", "lib.rs", "if h >= c {", "if h > c {"),
    ("two-span-projection", "lib.rs", "h.wrapping_sub(c)", "h % c.max(1)"),
    ("two-span-projection", "lib.rs", "b.wrapping_add(c.wrapping_mul(80))",
     "b.wrapping_add(a.wrapping_add(n).wrapping_mul(80))"),
    ("buffer-hash32", "src/lib.rs", "rotate_left(18)", "rotate_left(17)"),
    ("buffer-hash32", "src/lib.rs", "if len >= 16 {", "if len > 16 {"),
    ("buffer-hash32", "src/lib.rs", "value.wrapping_add(len as u32)", "value.wrapping_add(offset as u32)"),
    ("newline-requests", "src/lib.rs", "*flag = has_lf as u8;", "*flag |= has_lf as u8;"),
    ("newline-requests", "src/lib.rs", "if *flag != 0 {", "if *flag == 1 {"),
    ("newline-requests", "src/lib.rs", "if callback(flag,piece) != 0 { return 1; }",
     "let status = callback(flag,piece); if status != 0 { return status; }"),
    ("ready-identity", "src/lib.rs", "enabled != 1", "enabled == 0"),
    ("ready-identity", "src/lib.rs", "(1u64 << 63) - 1", "1u64 << 63"),
    ("ready-identity", "src/lib.rs", "row.word != key.word", "row.word as u8 != key.word as u8"),
]


def cargo_test(crate, target):
    return subprocess.run(
        ["cargo", "+1.95.0", "test", "--offline", "--locked", "--test", "target_emulation",
         "--manifest-path", str(crate / "Cargo.toml")],
        env=dict(os.environ, CARGO_TARGET_DIR=str(target)), capture_output=True, text=True)


class EvenLeafEmulation(unittest.TestCase):
    def test_rows_rederive_from_target(self):
        run = subprocess.run([sys.executable, str(PACKET / "verify.py")], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)

    @unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
    def test_sources_match_and_wrong_sources_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory)
            for name in sorted({row[0] for row in WRONG}):
                run = cargo_test(ROOT / f"src/node115-{name}", scratch / "target")
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            for index, (name, path, old, new) in enumerate(WRONG):
                with self.subTest(crate=name, old=old, new=new):
                    copy = scratch / str(index)
                    shutil.copytree(ROOT / f"src/node115-{name}", copy)
                    source = (copy / path).read_text()
                    self.assertEqual(source.count(old), 1)
                    (copy / path).write_text(source.replace(old, new))
                    run = cargo_test(copy, scratch / "target")
                    self.assertNotEqual(run.returncode, 0)
                    self.assertIn("test result: FAILED. 0 passed; 1 failed", run.stdout, run.stderr)


if __name__ == "__main__":
    unittest.main()
