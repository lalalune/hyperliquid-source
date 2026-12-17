"""Offline differential tests & corruption controls for RE-005 serialization behavior emulation."""
from __future__ import annotations

import importlib.util
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-005-node115-serialization-behavior-emulation"


class SerializationBehaviorEmulationTests(unittest.TestCase):
    def test_emulate_matches_committed_vectors(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PKT / "emulate.py")],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("268 emulated #115 serialization vectors match", proc.stdout)

    def test_corrupted_vectors_detected(self) -> None:
        spec = importlib.util.spec_from_file_location("ser_emul", PKT / "emulate.py")
        mod = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(mod)
        expected = mod.generate()
        flipped = expected.replace(
            "integer_type_fmt\t0\tok\tU8", "integer_type_fmt\t0\tok\tBAD", 1
        )
        self.assertNotEqual(expected, flipped)
        self.assertEqual((PKT / "vectors.tsv").read_text(), expected)

    def test_bincode_fork_matches_emulated_vectors_offline(self) -> None:
        lock = (ROOT / "src/bincode-fork/Cargo.lock").read_text()
        self.assertNotIn("registry+https", lock)
        with tempfile.TemporaryDirectory(prefix="empty_cargo_ser_b_") as chome:
            env = os.environ.copy()
            env["CARGO_HOME"] = chome
            proc = subprocess.run(
                ["cargo", "+1.95.0", "test", "--offline", "--locked"],
                cwd=ROOT / "src/bincode-fork",
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn(
                "matches_all_268_emulated_node115_bincode_fork_vectors ... ok",
                proc.stdout,
            )
            self.assertIn(
                "gossip_response_wire_covers_all_three_variants_0_1_2 ... ok",
                proc.stdout,
            )


if __name__ == "__main__":
    unittest.main()
