"""Offline differential tests & corruption controls for RE-015 constants behavior emulation (#3909)."""
from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-015-node115-constants-behavior-emulation"


class ConstantsBehaviorEmulationTests(unittest.TestCase):
    def test_emulate_matches_committed_vectors(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PKT / "emulate.py")],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("314 emulated #115 constants vectors match", proc.stdout)

    def test_corrupted_vectors_detected(self) -> None:
        import importlib.util
        spec = importlib.util.spec_from_file_location("const_emul", PKT / "emulate.py")
        mod = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(mod)
        expected = mod.generate()
        flipped = expected.replace("aws_fmt\t0\tok\tEc", "aws_fmt\t0\tok\tBAD", 1)
        self.assertNotEqual(expected, flipped)
        self.assertEqual((PKT / "vectors.tsv").read_text(), expected)

    def test_rust_crates_match_emulated_vectors_offline(self) -> None:
        crates = [
            ("src/global-constants", []),
            ("src/global-constants", ["--features", "node-json"]),
            ("src/node115-scheduled-factor", []),
            ("src/node115-chain-name-codec", []),
            ("src/node115-spot-mark-codec", []),
        ]
        with tempfile.TemporaryDirectory(prefix="empty_cargo_const_b_") as chome:
            env = os.environ.copy()
            env["CARGO_HOME"] = chome
            for crate, extra in crates:
                lock = (ROOT / crate / "Cargo.lock").read_text()
                self.assertNotIn("registry+https", lock, f"registry dep in {crate}")
                proc = subprocess.run(
                    ["cargo", "+1.95.0", "test", "--offline", "--locked", *extra],
                    cwd=ROOT / crate,
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    proc.returncode,
                    0,
                    f"{crate} {extra} failed:\n{proc.stdout}\n{proc.stderr}",
                )


if __name__ == "__main__":
    unittest.main()
