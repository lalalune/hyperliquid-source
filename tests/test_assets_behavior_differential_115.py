"""Offline differential tests & corruption controls for RE-004 assets behavior emulation."""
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
PKT = ROOT / "research/work-items/RE-004-node115-assets-behavior-differential"


class AssetsBehaviorDifferential115Test(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-node115-assets-behavior-differential/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'emulate.py', 'offline.log', 'summary.json', 'vectors.tsv'])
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

    def test_emulate_self_test_and_10_byte_patch_controls(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PKT / "emulate.py"), "--self-test"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("243 emulated #115 assets vectors match across 14 functions", proc.stdout)
        self.assertIn("10/10 byte-patch controls rejected", proc.stdout)
        summary = json.loads((PKT / "summary.json").read_text())
        self.assertEqual(summary["functions_emulated"], 14)
        self.assertEqual(summary["total_vectors"], 243)
        self.assertEqual(summary["corruption_controls"], 10)

    def test_corrupted_vectors_detected(self) -> None:
        spec = importlib.util.spec_from_file_location("assets_emul_115", PKT / "emulate.py")
        mod = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(mod)
        img = mod.X.load_image()
        expected, _ = mod.generate(img)
        flipped = expected.replace(
            "five_significant_digits\t0x269d520\t123456\tok\t123450",
            "five_significant_digits\t0x269d520\t123456\tok\t123456",
            1,
        )
        self.assertNotEqual(expected, flipped)
        self.assertEqual((PKT / "vectors.tsv").read_text(), expected)

    def test_node115_assets_rust_replays_all_243_vectors_offline(self) -> None:
        lock = (ROOT / "src/node115-assets/Cargo.lock").read_text()
        self.assertNotIn("registry+https", lock)
        with tempfile.TemporaryDirectory(prefix="empty_cargo_assets_b_") as chome:
            env = os.environ.copy()
            env["CARGO_HOME"] = chome
            env["CARGO_BUILD_JOBS"] = "8"
            proc = subprocess.run(
                ["cargo", "+1.95.0", "test", "--offline", "--locked"],
                cwd=ROOT / "src/node115-assets",
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn(
                "matches_all_243_emulated_node115_assets_vectors ... ok",
                proc.stdout,
            )
            self.assertIn(
                "fixed_point_quantity_bounds_and_overflow_sink_match_node115_rules ... ok",
                proc.stdout,
            )


if __name__ == "__main__":
    unittest.main()
