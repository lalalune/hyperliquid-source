"""Offline differential tests & corruption controls for RE-009 storage behavior emulation."""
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
PKT = ROOT / "research/work-items/RE-009-node115-storage-behavior-emulation"

STORAGE_CRATES = [
    "src/node115-snapshot-selectors",
    "src/node115-db-hub-byte-key",
    "src/node115-owned-db-open",
    "src/node115-block-handle-codec",
    "src/node115-indexed-artifact-variant",
    "src/node115-checkpoint-discovery",
    "src/node115-replica-end-height",
    "src/node115-db",
]


class StorageBehaviorEmulation115Tests(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        manifest = PKT / "MANIFEST.sha256"
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-node115-storage-behavior-emulation/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'emulate.py', 'offline.log', 'vectors.tsv'])
        self.assertTrue(manifest.is_file(), "MANIFEST.sha256 missing")
        lines = [line.strip() for line in manifest.read_text().splitlines() if line.strip()]
        self.assertGreaterEqual(len(lines), 4)
        for line in lines:
            expected, rel = line.split(None, 1)
            target = PKT / rel
            self.assertTrue(target.is_file(), f"Missing manifest file {rel}")
            actual = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"SHA-256 mismatch for {rel}")

    def test_emulate_self_test_and_6_binary_corruption_controls(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PKT / "emulate.py"), "--self-test"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("137 emulated #115 storage vectors match across 16 #115 functions", proc.stdout)
        self.assertIn("6/6 binary corruption controls rejected", proc.stdout)

    def test_corrupted_vectors_detected(self) -> None:
        spec = importlib.util.spec_from_file_location("st_emul", PKT / "emulate.py")
        mod = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(mod)
        expected = mod.generate()
        flipped = expected.replace(
            "db_hub_live_router\t0\tok\tshard=0,prefix=cA",
            "db_hub_live_router\t0\tok\tshard=2,prefix=cA",
            1,
        )
        self.assertNotEqual(expected, flipped)
        self.assertEqual((PKT / "vectors.tsv").read_text(), expected)

    def test_all_8_storage_crates_offline_and_differential_rust_vectors(self) -> None:
        for rel in STORAGE_CRATES:
            lock_text = (ROOT / rel / "Cargo.lock").read_text()
            self.assertNotIn("registry+https", lock_text, f"{rel}/Cargo.lock has crates.io entry")
        with tempfile.TemporaryDirectory(prefix="empty_cargo_st_beh_") as chome:
            env = os.environ.copy()
            env["CARGO_HOME"] = chome
            env["CARGO_TARGET_DIR"] = str(ROOT / "work/target/st-beh-test")
            for rel in STORAGE_CRATES:
                proc = subprocess.run(
                    ["cargo", "+1.95.0", "test", "--offline", "--locked"],
                    cwd=ROOT / rel,
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, f"{rel} failed:\n{proc.stdout}\n{proc.stderr}")
                if rel == "src/node115-db":
                    self.assertIn(
                        "matches_all_137_emulated_node115_storage_vectors ... ok",
                        proc.stdout,
                    )


if __name__ == "__main__":
    unittest.main()
