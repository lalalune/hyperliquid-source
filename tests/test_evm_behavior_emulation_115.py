"""Offline behavior emulation & Rust differential tests for `evm` (node #115)."""
from __future__ import annotations

import hashlib
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-011-node115-evm-behavior-emulation"


class TestEvmBehaviorEmulation115(unittest.TestCase):
    def test_manifest_integrity(self) -> None:
        manifest = (PKT / "MANIFEST.sha256").read_text().strip().splitlines()
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-node115-evm-behavior-emulation/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'emulate.py', 'summary.json', 'vectors.tsv'])
        self.assertGreaterEqual(len(manifest), 4)
        for line in manifest:
            expected, rel = line.split(None, 1)
            actual = hashlib.sha256((PKT / rel.strip()).read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"SHA-256 mismatch for {rel}")

    def test_live_emulation_and_byte_patch_controls(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PKT / "emulate.py"), "--self-test"],
            cwd=ROOT,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout)
        self.assertIn("OK: 208 emulated #115 evm vectors match", proc.stdout)
        self.assertIn("8/8 byte-patch controls rejected", proc.stdout)

    def test_tampered_vectors_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad = pathlib.Path(td) / "vectors.tsv"
            bad.write_text((PKT / "vectors.tsv").read_text().replace("div:5", "div:6", 1))
            proc = subprocess.run(
                [sys.executable, str(PKT / "emulate.py"), "--verify", "--vectors", str(bad)],
                cwd=ROOT,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0, "tampered vectors.tsv must be rejected")

    def test_offline_rust_differential_replay_empty_cargo_home(self) -> None:
        lock_text = (ROOT / "src/evm/Cargo.lock").read_text()
        self.assertNotIn("registry+https", lock_text)
        with tempfile.TemporaryDirectory(prefix="evm-beh-ch-") as ch:
            env = dict(os.environ)
            env["CARGO_HOME"] = ch
            proc = subprocess.run(
                [
                    "cargo",
                    "+1.95.0",
                    "test",
                    "--offline",
                    "--locked",
                    "--manifest-path",
                    str(ROOT / "src/evm/Cargo.toml"),
                    "--test",
                    "behavior_emulation_115",
                    "--test",
                    "executor",
                ],
                cwd=ROOT,
                env=env,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout)
            self.assertIn("test replay_all_emulated_node115_evm_vectors ... ok", proc.stdout)


if __name__ == "__main__":
    unittest.main()
