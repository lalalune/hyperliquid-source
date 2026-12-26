"""Independent verification and negative controls for RE-012 (#3927) node-runtime wave3 zero-peeking relocations."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = ROOT / "research/work-items/RE-012-i3927-node-runtime-relocations-wave3"
sys.path.insert(0, str(ROOT / "tools"))

import verify_packets  # noqa: E402

_SPEC = importlib.util.spec_from_file_location("node_runtime_wave3_relocs_115", PACKET_DIR / "rebuild.py")
if _SPEC is None or _SPEC.loader is None:
    raise RuntimeError("Failed to load RE-012-i3927-node-runtime-relocations-wave3/rebuild.py")
mod = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(mod)


class NodeRuntimeI3927RelocationsWave3115Tests(unittest.TestCase):
    def test_manifest_integrity(self):
        entries = verify_packets.parse_manifest(PACKET_DIR / "MANIFEST.sha256")
        self.assertEqual({rel for _, rel in entries}, {'README.md', 'comparison.json', 'placed.bin', 'rebuild.py'})
        for expected, rel in entries:
            p = PACKET_DIR / rel
            self.assertTrue(p.is_file(), f"Missing manifest file: {rel}")
            actual = hashlib.sha256(p.read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"Digest mismatch for {rel}")

    def test_deterministic_zero_peeking_rebuild_and_negative_controls(self):
        placed_blob, comparison, _delta = mod.build_packet(ROOT)
        comp_bytes = (json.dumps(comparison, indent=2) + "\n").encode("utf-8")

        self.assertEqual(comparison["target_sha256"], mod.TARGET_SHA256)
        self.assertEqual(comparison["target_size"], mod.TARGET_SIZE)
        self.assertEqual(placed_blob, (PACKET_DIR / "placed.bin").read_bytes())
        self.assertEqual(comp_bytes, (PACKET_DIR / "comparison.json").read_bytes())

        s = comparison["summary"]
        self.assertEqual(s["windows_upgraded"], 25)
        self.assertEqual(s["newly_raw_equal_windows"], 5)
        self.assertEqual(s["newly_raw_equal_bytes"], 476)
        self.assertEqual(s["total_bytes"], 7328)
        self.assertEqual(s["raw_equal_bytes_before"], 6434)
        self.assertEqual(s["raw_equal_bytes_after"], 6987)
        self.assertEqual(s["raw_equal_bytes_gain"], 553)
        self.assertEqual(s["total_relocations"], 261)
        self.assertEqual(s["relocations_placed"], 167)
        self.assertEqual(s["surviving_relocations"], 94)

        neg = comparison["negative_controls"]
        self.assertEqual(neg["reloc_shift_plus8_rejected"], 167)
        self.assertEqual(neg["body_bitflip_rejected"], 25)
        self.assertEqual(neg["window_start_shift_plus4_rejected"], 25)
        self.assertEqual(neg["disp_sign_flip_rejected"], 25)

        # Negative control: flipping a placed byte on a newly raw-equal window breaks target SHA-256
        rec0 = next(r for r in comparison["records"] if r["raw_equal"])
        good = placed_blob[rec0["placed_offset"] : rec0["placed_offset"] + rec0["size"]]
        self.assertEqual(hashlib.sha256(good).hexdigest(), rec0["target_body_sha256"])
        bad = bytearray(good)
        bad[0] ^= 0x01
        self.assertNotEqual(hashlib.sha256(bytes(bad)).hexdigest(), rec0["target_body_sha256"])

    def test_staged_byte_progress_load_coverage_post_promotion_safe(self):
        placed_blob, comparison, delta = mod.build_packet(ROOT)
        comp_bytes = (json.dumps(comparison, indent=2) + "\n").encode("utf-8")
        cov = mod.stage_check(ROOT, placed_blob, comp_bytes, delta)
        nr = cov["components"]["node-runtime"]
        self.assertGreaterEqual(nr["raw_equal_windows"], 9)
        self.assertGreaterEqual(nr["raw_equal_bytes"], 24_705)
        by_id = {w["id"]: w for w in cov["windows"]}
        for rec in comparison["records"]:
            self.assertIn(rec["id"], by_id)
            self.assertTrue(by_id[rec["id"]]["relocation_qualified"])
            if rec["raw_equal"]:
                self.assertTrue(by_id[rec["id"]]["raw_equal"])


if __name__ == "__main__":
    unittest.main()
