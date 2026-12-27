"""RE-012 / #3911 regression tests for the four clean-room transport
(`net_utils/src/tcp/typed.rs`) inlined-`DecoderImpl` `maybe_block_in_place`
Wave 3 FDEs (+5,411 B).
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3911-net-utils-maybe-block-in-place-wave3"
sys.path.insert(0, str(ROOT / "tools"))

import byte_progress as bp


def _load_verify():
    spec = importlib.util.spec_from_file_location(
        "net_utils_bip_wave3_verify", PACKET / "verify.py"
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("failed to load packet verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestTransportNetUtilsMaybeBlockInPlaceWave3115(unittest.TestCase):
    def test_manifest_and_committed_comparison_are_consistent(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3911-net-utils-maybe-block-in-place-wave3/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['Cargo.lock', 'Cargo.toml', 'README.md', 'comparison.json', 'driver.rs', 'lib.rs', 'placed.bin', 'unlinked.bin', 'verify.py'])
        manifest = PACKET / "MANIFEST.sha256"
        self.assertTrue(manifest.is_file(), "MANIFEST.sha256 missing")
        entries = [
            line.strip().split("  ", 1)
            for line in manifest.read_text().splitlines()
            if line.strip()
        ]
        self.assertEqual(len(entries), 9)
        for digest, rel in entries:
            path = PACKET / rel
            self.assertTrue(path.is_file(), f"missing manifest file {rel}")
            actual = hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertEqual(actual, digest, f"SHA-256 mismatch for {rel}")

        lock_text = (PACKET / "Cargo.lock").read_text()
        self.assertNotIn("signal-hook-registry", lock_text)

        doc = json.loads((PACKET / "comparison.json").read_text())
        self.assertEqual(
            doc["target_sha256"],
            "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
        )
        s = doc["summary"]
        self.assertEqual(s["windows"], 4)
        self.assertEqual(s["bytes"], 5411)
        self.assertEqual(s["total_relocations"], 168)
        self.assertEqual(s["placed_relocations"], 132)
        self.assertEqual(s["masked_relocations"], 36)
        self.assertEqual(s["placed_raw_equal_bytes"], 5290)
        self.assertTrue(s["all_relocation_qualified"])
        self.assertEqual(s["non_relocation_diffs"], 0)
        self.assertEqual(len(doc["records"]), 4)
        for rec in doc["records"]:
            self.assertIn("source_offset", rec)
            self.assertIn("source_body_sha256", rec)
            self.assertIn("relocations", rec)
            self.assertTrue(rec["relocation_qualified"])
            self.assertEqual(rec["non_relocation_difference_offsets"], [])

    def test_committed_artifacts_match_node115_and_stage_cleanly(self) -> None:
        verify = _load_verify()
        doc = json.loads((PACKET / "comparison.json").read_text())
        placed_blob = (PACKET / "placed.bin").read_bytes()
        unlinked_blob = (PACKET / "unlinked.bin").read_bytes()
        self.assertEqual(
            hashlib.sha256(placed_blob).hexdigest(), doc["placed_bin_sha256"]
        )
        self.assertEqual(
            hashlib.sha256(unlinked_blob).hexdigest(), doc["unlinked_bin_sha256"]
        )

        elf_path = ROOT / "artifacts/node/115/hl-node"
        if not elf_path.is_file():
            self.skipTest("node #115 ELF artifact not present")

        im = verify.load_image(elf_path)
        for rec in doc["records"]:
            off = rec["source_offset"]
            length = rec["bytes"]
            pb = placed_blob[off : off + length]
            tgt = verify.read(im, rec["start"], length)
            cmp_res = bp.compare(pb, tgt, rec["relocations"])
            self.assertTrue(cmp_res["relocation_qualified"])
            self.assertEqual(cmp_res["non_relocation_difference_offsets"], [])
            self.assertEqual(cmp_res["raw_equal_bytes"], rec["placed_raw_equal_bytes"])

        staged = verify.check_registry_and_stage(
            doc["records"],
            PACKET / "placed.bin",
            PACKET / "comparison.json",
        )
        self.assertEqual(staged["already_promoted"] + staged["staged_net_new"], 4)

    def test_live_double_build_and_rust_unit_tests(self) -> None:
        elf_path = ROOT / "artifacts/node/115/hl-node"
        if not elf_path.is_file():
            self.skipTest("node #115 ELF artifact not present")

        meta = subprocess.run(
            [
                "cargo",
                "+1.95.0",
                "metadata",
                "--offline",
                "--locked",
                "--manifest-path",
                str(PACKET / "Cargo.toml"),
                "--format-version=1",
            ],
            capture_output=True,
            text=True,
        )
        if meta.returncode != 0:
            self.skipTest(f"offline cargo cache missing deps: {meta.stderr.strip()}")

        with tempfile.TemporaryDirectory(prefix="hl115-net-utils-bip-w3-test-") as tmp:
            env = os.environ.copy()
            env["CARGO_TARGET_DIR"] = tmp
            env["CARGO_NET_OFFLINE"] = "true"
            rust_test = subprocess.run(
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
                rust_test.returncode,
                0,
                f"cargo test failed:\n{rust_test.stdout}\n{rust_test.stderr}",
            )

        verify = _load_verify()
        out = verify.generate_and_verify(generate=False, double_build=True)
        self.assertEqual(out["summary"]["windows"], 4)
        self.assertEqual(out["summary"]["bytes"], 5411)
        self.assertEqual(out["summary"]["placed_raw_equal_bytes"], 5290)
        self.assertEqual(out["summary"]["non_relocation_diffs"], 0)
        self.assertEqual(out["negative_controls"]["shifted_va_rejections"], 4)
        self.assertEqual(
            out["negative_controls"]["non_reloc_bitflip_rejections"], 5267
        )


if __name__ == "__main__":
    unittest.main()
