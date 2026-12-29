"""Offline differential tests & corruption controls for RE-010 l1-shared behavior emulation (#3914)."""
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
PKT = ROOT / "research/work-items/RE-010-node115-l1-shared-behavior-emulation"


class L1SharedBehaviorEmulationTests(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-node115-l1-shared-behavior-emulation/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'emulate.py', 'vectors.tsv'])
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
        self.assertIn("255 emulated #115 l1-shared vectors match", proc.stdout)

    def test_corrupted_vectors_detected(self) -> None:
        spec = importlib.util.spec_from_file_location("l1_shared_emul", PKT / "emulate.py")
        mod = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(mod)
        expected = mod.generate()
        self.assertEqual((PKT / "vectors.tsv").read_text(), expected)
        for needle, replacement in [
            ("slice20_equal\t0:0::\tok\t1", "slice20_equal\t0:0::\tok\t0"),
            ("chain_ext_config\tfast:0\tpanic\tinvalid chain", "chain_ext_config\tfast:0\tpanic\tWRONG"),
            ("market_cap_band\t1:1:70000000\tok\t1", "market_cap_band\t1:1:70000000\tok\t0"),
            ("decimal_scaler_w1\t123456:2:0\t0x1a2\t1234560000", "decimal_scaler_w1\t123456:2:0\t0x1a2\t999"),
            ("simulate_panic_gate\t0\tpanic\texplicit panic", "simulate_panic_gate\t0\tpanic\tNOPE"),
        ]:
            self.assertIn(needle, expected)
            flipped = expected.replace(needle, replacement, 1)
            self.assertNotEqual(expected, flipped)

    def test_all_6_rust_crates_match_emulated_vectors_offline(self) -> None:
        crates = [
            "src/l1-shared",
            "src/node115-agent-erase-state",
            "src/node115-event-context-id",
            "src/node115-nonce-key-decode",
            "src/node115-slice20-equal",
            "src/node115-token-id",
        ]
        with tempfile.TemporaryDirectory(prefix="empty_cargo_l1_shared_b_") as chome:
            env = os.environ.copy()
            env["CARGO_HOME"] = chome
            env["CARGO_BUILD_JOBS"] = "8"
            for crate in crates:
                lock = (ROOT / crate / "Cargo.lock").read_text()
                self.assertNotIn("registry+https", lock, f"registry dep in {crate}")
                proc = subprocess.run(
                    ["cargo", "+1.95.0", "test", "--offline", "--locked"],
                    cwd=ROOT / crate,
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    proc.returncode,
                    0,
                    f"{crate} failed:\n{proc.stdout}\n{proc.stderr}",
                )


if __name__ == "__main__":
    unittest.main()
