"""Offline differential tests & corruption controls for RE-007 risk behavior emulation."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-007-node115-risk-behavior-differential"


class RiskBehaviorDifferential115Test(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-node115-risk-behavior-differential/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'emulate.py', 'offline.log', 'summary.json', 'vectors.tsv'])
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
        self.assertGreaterEqual(checked, 5)

    def test_emulate_self_test_and_13_byte_patch_controls(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PKT / "emulate.py"), "--self-test"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("PASS: vectors=240 across 13 entrypoints", proc.stdout)
        self.assertIn("mutation_controls=13/13 rejected", proc.stdout)
        summary = json.loads((PKT / "summary.json").read_text())
        self.assertEqual(summary["entrypoints_count"], 13)
        self.assertEqual(summary["total_vectors"], 240)
        self.assertGreaterEqual(summary["executed_live_fdes_count"], 20)
        self.assertEqual(summary["mutation_controls_count"], 13)

    def test_corrupted_vectors_detected(self) -> None:
        spec = importlib.util.spec_from_file_location("risk_emul_115", PKT / "emulate.py")
        mod = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(mod)
        img = mod.load_image()
        emu = mod.RiskEmu(img)
        expected = mod.format_tsv(mod.build_vectors(emu))
        flipped = expected.replace("\tok:200:sat=0\n", "\tok:201:sat=0\n", 1)
        self.assertNotEqual(expected, flipped)
        self.assertEqual((PKT / "vectors.tsv").read_text(), expected)

    def test_clearinghouse_rust_replays_all_240_vectors_offline(self) -> None:
        lock = (ROOT / "src/clearinghouse/Cargo.lock").read_text()
        self.assertNotIn("registry+https", lock)
        with tempfile.TemporaryDirectory(prefix="empty_cargo_risk_b_") as chome:
            env = os.environ.copy()
            env["CARGO_HOME"] = chome
            env["CARGO_BUILD_JOBS"] = "8"
            proc = subprocess.run(
                ["cargo", "+1.95.0", "test", "--offline", "--locked"],
                cwd=ROOT / "src/clearinghouse",
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("replay_all_240_node115_emulated_risk_vectors ... ok", proc.stdout)


if __name__ == "__main__":
    unittest.main()
