"""RE-012 / #3911 tests for the 5 clean-room `net_utils/src/rw_lock.rs`
`maybe_block_in_place` FDE reconstructions (+3,732 B).
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3911-rwlock-maybe-block-in-place"

_SPEC = importlib.util.spec_from_file_location("rwlock_bip_verify", PACKET / "verify.py")
if _SPEC is None or _SPEC.loader is None:
    raise RuntimeError("failed to load verify.py")
mod = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(mod)


class TestTransportRwlockMaybeBlockInPlace115(unittest.TestCase):
    def test_manifest_and_schema(self) -> None:
        manifest = PACKET / "MANIFEST.sha256"
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3911-rwlock-maybe-block-in-place/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['Cargo.lock', 'Cargo.toml', 'README.md', 'comparison.json', 'driver.rs', 'lib.rs', 'placed.bin', 'unlinked.bin', 'verify.py'])
        self.assertTrue(manifest.is_file())
        lines = [
            ln.strip()
            for ln in manifest.read_text().splitlines()
            if ln.strip()
        ]
        self.assertGreaterEqual(len(lines), 8)
        for ln in lines:
            expected, rel = ln.split(None, 1)
            p = PACKET / rel
            self.assertTrue(p.is_file(), f"missing {rel}")
            actual = hashlib.sha256(p.read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"digest mismatch for {rel}")

        comp = json.loads((PACKET / "comparison.json").read_text())
        self.assertEqual(comp["target_sha256"], mod.TARGET_SHA256)
        self.assertEqual(comp["totals"]["window_count"], 5)
        self.assertEqual(comp["totals"]["total_bytes"], 3732)
        self.assertEqual(comp["totals"]["placed_raw_equal_bytes"], 3687)
        self.assertEqual(comp["totals"]["placed_relocations"], 154)
        self.assertEqual(comp["totals"]["remaining_masked_relocations"], 15)
        for rec in comp["records"]:
            self.assertTrue(rec["unlinked_comparison"]["relocation_qualified"])
            self.assertTrue(rec["placed_comparison"]["relocation_qualified"])
            self.assertEqual(
                rec["placed_comparison"]["non_relocation_difference_offsets"], []
            )

    def test_offline_verification_and_controls(self) -> None:
        res = mod.generate_and_verify(write=False, double_build=False, no_build=True)
        neg = res["negative_controls"]
        self.assertTrue(neg["wrong_digest_rejected"])
        self.assertEqual(neg["target_shift_4b_rejected"], 5)
        self.assertEqual(neg["single_bit_flip_rejected"], 5)
        self.assertEqual(neg["placed_reloc_shift_8b_rejected"], 154)
        self.assertEqual(res["stage"]["partial_overlaps"], 0)
        self.assertEqual(res["stage"]["staged_window_count"], 5)
        self.assertEqual(res["stage"]["staged_raw_equal_bytes"], 3687)

    def test_live_double_build_and_rust_unit_tests(self) -> None:
        env = os.environ.copy()
        env["CARGO_NET_OFFLINE"] = "true"
        probe = subprocess.run(
            [
                "cargo",
                "+1.95.0",
                "metadata",
                "--offline",
                "--locked",
                "--format-version",
                "1",
                "--manifest-path",
                str(PACKET / "Cargo.toml"),
            ],
            env=env,
            capture_output=True,
            text=True,
        )
        if probe.returncode != 0:
            self.skipTest(
                f"offline cargo cache missing locked tokio 1.53.1 deps: {probe.stderr.strip()}"
            )
        res = mod.generate_and_verify(write=False, double_build=True, no_build=False)
        self.assertEqual(res["comparison"]["totals"]["placed_raw_equal_bytes"], 3687)
        with tempfile.TemporaryDirectory(prefix="rwlock-bip-test-") as td:
            env["CARGO_TARGET_DIR"] = td
            proc = subprocess.run(
                [
                    "cargo",
                    "+1.95.0",
                    "test",
                    "--offline",
                    "--locked",
                    "--manifest-path",
                    str(PACKET / "Cargo.toml"),
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"cargo test failed:\n{proc.stdout}\n{proc.stderr}",
            )


if __name__ == "__main__":
    unittest.main()
