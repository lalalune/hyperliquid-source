"""Offline verification and negative controls for RE-012-i3921-save-l4-wrappers-and-ctor."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = ROOT / "research" / "work-items" / "RE-012-i3921-save-l4-wrappers-and-ctor"

sys.path.insert(0, str(ROOT / "tools"))
import verify_packets  # noqa: E402

_SPEC = importlib.util.spec_from_file_location(
    "info_api_i3921_save_l4_wrappers_rebuild",
    PACKET_DIR / "rebuild.py",
)
rebuild = importlib.util.module_from_spec(_SPEC)
assert _SPEC and _SPEC.loader
_SPEC.loader.exec_module(rebuild)


class InfoApiI3921SaveL4Wrappers115Tests(unittest.TestCase):
    def test_manifest_and_forbid_unsafe(self) -> None:
        manifest = verify_packets.parse_manifest(PACKET_DIR / "MANIFEST.sha256")
        self.assertEqual({rel.strip().lstrip('*') for _, rel in manifest}, {'README.md', 'bodies.bin', 'offline.log', 'rebuild.py', 'records.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/l4_bin/Cargo.toml', 'harness/l4_bin/src/main.rs', 'harness/l4_lib/Cargo.toml', 'harness/l4_lib/src/lib.rs'})
        for expected, rel_name in manifest:
            target = PACKET_DIR / rel_name
            self.assertTrue(target.exists(), f"Missing manifest file: {rel_name}")
            actual = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"Digest mismatch for {rel_name}")

        rs_files = sorted((PACKET_DIR / "harness").rglob("*.rs"))
        self.assertEqual(len(rs_files), 2)
        for rs in rs_files:
            text = rs.read_text()
            self.assertIn("#![forbid(unsafe_code)]", text)

    def test_committed_bodies_and_negative_controls(self) -> None:
        hl_data, hl_segs = rebuild.load_elf_segments(rebuild.BINARY_PATH)
        self.assertEqual(rebuild.sha256_bytes(hl_data), rebuild.EXPECTED_BINARY_SHA256)
        report = rebuild.verify_committed(hl_data, hl_segs)
        totals = report["totals"]
        self.assertEqual(totals["windows"], 6)
        self.assertEqual(totals["bytes"], 1266)
        self.assertEqual(totals["relocation_count"], 46)
        self.assertEqual(totals["relocation_bytes"], 184)
        self.assertEqual(totals["non_relocation_diffs"], 0)
        self.assertEqual(
            totals["equal_non_relocation_bytes"], totals["non_relocation_bytes"]
        )

        ctrls = rebuild.run_negative_controls(report, hl_data, hl_segs)
        self.assertEqual(ctrls["bit_flips_rejected"], 6)
        self.assertEqual(ctrls["reloc_shifts_rejected"], 46)
        self.assertEqual(ctrls["truncations_rejected"], 6)
        self.assertEqual(ctrls["bad_kinds_rejected"], 6)

    def test_staged_byte_progress_zero_overlaps(self) -> None:
        report = json.loads((PACKET_DIR / "records.json").read_text())
        delta = rebuild.make_delta(report)
        self.assertEqual(len(delta["windows"]), 6)
        self.assertTrue(
            all(w["id"].startswith("node115-fp-i3921-") for w in delta["windows"])
        )
        info_cov = rebuild.stage_check(delta)
        self.assertGreaterEqual(info_cov["windows"], 174)
        self.assertGreaterEqual(info_cov["bytes"], 46859)
        self.assertEqual(
            info_cov["equal_non_relocation_bytes"], info_cov["non_relocation_bytes"]
        )


if __name__ == "__main__":
    unittest.main()
