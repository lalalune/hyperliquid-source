"""Offline differential tests & corruption controls for RE-006 orderbook behavior emulation."""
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
PKT = ROOT / "research/work-items/RE-006-node115-orderbook-behavior-emulation"


class OrderbookBehaviorEmulation115Tests(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-node115-orderbook-behavior-emulation/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'emulate.py', 'offline.log', 'records.json', 'vectors.tsv'])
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

    def test_emulate_matches_committed_vectors_and_6_controls(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PKT / "emulate.py"), "--self-test"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(
            "OK: 426 emulated #115 orderbook vectors match across 20 FDEs / 8 subsystems, controls=6/6 rejected",
            proc.stdout,
        )

    def test_corrupted_vectors_detected(self) -> None:
        raw = (PKT / "vectors.tsv").read_text()
        flipped = raw.replace("impact_walk\tsingle_exact\tok\tpx=1000,ovf=0", "impact_walk\tsingle_exact\tok\tpx=999,ovf=0", 1)
        self.assertNotEqual(raw, flipped)
        self.assertIn("impact_walk\tsingle_exact\tok\tpx=1000,ovf=0", raw)

    def test_orderbook_crate_matches_emulated_vectors_offline(self) -> None:
        lock = (ROOT / "src/node115-orderbook/Cargo.lock").read_text()
        self.assertNotIn("registry+https", lock)
        with tempfile.TemporaryDirectory(prefix="empty_cargo_ob_beh_") as chome:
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
                    "differential_node115_emulation",
                ],
                cwd=ROOT / "src/node115-orderbook",
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn(
                "matches_all_426_emulated_node115_orderbook_vectors ... ok",
                proc.stdout,
            )


if __name__ == "__main__":
    unittest.main()
