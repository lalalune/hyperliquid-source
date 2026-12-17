"""Offline #115 differential emulation & Rust test suite for fees behavior gate (#3913)."""
from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]

EMULATION_PACKETS = [
    ("RE-004-node115-fee-tier-selection-115", "verify.py"),
    ("RE-004-node115-fee-trial-gate-115", "verify.py"),
    ("RE-004-node115-volume-maker-lane-115", "verify.py"),
    ("RE-004-node115-spot-fill-marker-115", "verify.py"),
    ("RE-004-node115-open-order-cap-emulation-115", "verify.py"),
    ("RE-004-node115-approve-builder-fee-emulation-115", "verify.py"),
    ("RE-004-node115-referral-rewards-scale-emulation-115", "verify.py"),
]

FEES_CRATES = [
    "src/node115-fee-point-classifier",
    "src/node115-fee-failure-selection",
    "src/node115-fee-map-iteration",
    "src/node115-fee-schedule-compose",
    "src/node115-fee-trial",
    "src/node115-builder-approval",
    "src/node115-fees",
    "src/node115-fees/indexed-credit",
]


class FeesBehaviorEmulationTests(unittest.TestCase):
    def test_all_live_emulation_packets_and_corruption_controls(self) -> None:
        for packet, script in EMULATION_PACKETS:
            path = ROOT / "research" / "work-items" / packet / script
            proc = subprocess.run(
                [sys.executable, str(path)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"{packet}/{script} failed:\n{proc.stdout}\n{proc.stderr}",
            )

    def test_all_fees_rust_crates_pass_offline_with_empty_cargo_home(self) -> None:
        with tempfile.TemporaryDirectory(prefix="empty_cargo_fees_b_") as chome:
            env = os.environ.copy()
            env["CARGO_HOME"] = chome
            env["CARGO_BUILD_JOBS"] = "8"
            for crate in FEES_CRATES:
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
                    f"{crate} offline test failed:\n{proc.stdout}\n{proc.stderr}",
                )


if __name__ == "__main__":
    unittest.main()
