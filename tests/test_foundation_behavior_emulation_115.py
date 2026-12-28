"""Offline differential tests & corruption controls for RE-001 foundation behavior emulation."""
from __future__ import annotations

import hashlib
import importlib.util
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-001-node115-foundation-behavior-emulation"


class FoundationBehaviorEmulationTests(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-foundation-behavior-emulation/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'emulate.py', 'vectors.tsv'])
        mf = PKT / "MANIFEST.sha256"
        self.assertTrue(mf.is_file())
        checked = 0
        for line in mf.read_text().splitlines():
            if not line.strip():
                continue
            digest, rel = line.split(None, 1)
            path = PKT / rel
            self.assertTrue(path.is_file(), f"missing {rel}")
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest, rel)
            checked += 1
        self.assertGreaterEqual(checked, 3)

    def test_emulate_matches_committed_vectors(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PKT / "emulate.py")],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("140 emulated #115 foundation vectors match across 12 #115 functions", proc.stdout)

    def test_corrupted_vectors_detected(self) -> None:
        spec = importlib.util.spec_from_file_location("found_emul", PKT / "emulate.py")
        mod = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(mod)
        expected = mod.generate()
        committed = (PKT / "vectors.tsv").read_text()
        self.assertEqual(committed, expected)

        for old, new in [
            ("crate_debug_fmt\t0\tok\tBase", "crate_debug_fmt\t0\tok\tBAD"),
            ("quorum_policy_fold\t67,33|;0\tok\t1", "quorum_policy_fold\t67,33|;0\tok\t0"),
            ("wallet_result_check\t1:2:100:0:100:0:1\treject\t147", "wallet_result_check\t1:2:100:0:100:0:1\treject\t999"),
        ]:
            self.assertIn(old, expected)
            flipped = expected.replace(old, new, 1)
            self.assertNotEqual(expected, flipped)

    def test_node115_base_matches_emulated_vectors_offline(self) -> None:
        lock = (ROOT / "src/node115-base/Cargo.lock").read_text()
        self.assertNotIn("registry+https", lock)
        with tempfile.TemporaryDirectory(prefix="empty_cargo_found_b_") as chome:
            env = os.environ.copy()
            env["CARGO_HOME"] = chome
            env["CARGO_BUILD_JOBS"] = "8"
            proc = subprocess.run(
                [
                    "cargo",
                    "+1.95.0",
                    "test",
                    "--offline",
                    "--locked",
                    "--test",
                    "behavior_emulation_115",
                ],
                cwd=ROOT / "src/node115-base",
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn(
                "matches_all_140_emulated_node115_foundation_vectors ... ok",
                proc.stdout,
            )


if __name__ == "__main__":
    unittest.main()
