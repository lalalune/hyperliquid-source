"""Independent offline verification and negative controls for RE-012-i3921-info-api-reference-placements."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3921-info-api-reference-placements"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


def _load_rebuild():
    spec = importlib.util.spec_from_file_location("i3921_info_api_ref_placements", PACKET / "rebuild.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class InfoApiI3921ReferencePlacements115Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.mod = _load_rebuild()
        self.comparison = json.loads((PACKET / "linked-comparison.json").read_text(encoding="utf-8"))
        self.linked = (PACKET / "linked-code.bin").read_bytes()

    def test_manifest_and_digests(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3921-info-api-reference-placements/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'linked-code.bin', 'linked-comparison.json', 'offline.log', 'rebuild.py'])
        entries = verify_packets.parse_manifest(PACKET / "MANIFEST.sha256")
        self.assertGreaterEqual(len(entries), 5)
        for want, rel in entries:
            target = PACKET / rel
            self.assertTrue(target.is_file(), f"missing manifest entry {rel}")
            self.assertEqual(hashlib.sha256(target.read_bytes()).hexdigest(), want, rel)
        self.assertEqual(hashlib.sha256(self.linked).hexdigest(), self.comparison["linked_code_sha256"])
        self.assertEqual(len(self.linked), self.comparison["linked_code_size"])

    def test_independent_rederivation_and_negative_controls(self) -> None:
        res = self.mod.derive_and_place()
        self.assertEqual(res["linked_blob"], self.linked)
        s = res["comparison"]["summary"]
        self.assertEqual(s, self.comparison["summary"])
        self.assertEqual(s["windows_total"], 168)
        self.assertEqual(s["windows_upgraded"], 168)
        self.assertEqual(s["bytes_total"], 45593)
        self.assertEqual(s["relocations_placed"], 1165)
        self.assertEqual(s["raw_equal_windows_after"], 41)
        self.assertEqual(s["raw_equal_bytes_after"], 44825)
        self.assertEqual(s["raw_equal_bytes_gain"], 4587)
        nc = s["negative_controls"]
        self.assertEqual(nc["shift_8_rejected"], 1165)
        self.assertEqual(nc["bit_flip_rejected"], 168)
        self.assertEqual(nc["alt_candidate_rejected"], 40)

    def test_staged_byte_progress_and_corruption_control(self) -> None:
        res = self.mod.derive_and_place()
        info_cov = self.mod.verify_staged_coverage(res)
        self.assertGreaterEqual(info_cov["windows"], 168)
        self.assertGreaterEqual(info_cov["bytes"], 45593)
        self.assertGreaterEqual(info_cov["raw_equal_windows"], 41)
        self.assertGreaterEqual(info_cov["raw_equal_bytes"], 44825)
        self.assertEqual(info_cov["relocation_qualified_windows"], info_cov["windows"])

        # Explicit corruption control on a 100% raw-equal visitor window (0 relocations)
        visitor_rec = next(r for r in self.comparison["records"] if r["raw_equal"])
        self.assertEqual(visitor_rec["relocations"], [])
        raw = self.linked[visitor_rec["source_offset"] : visitor_rec["source_offset"] + visitor_rec["bytes"]]
        mut = bytearray(raw)
        mut[14] ^= 0x01  # mutate placed PC32 displacement byte
        self.assertFalse(byte_progress.compare(bytes(mut), raw, [])["raw_equal"])


if __name__ == "__main__":
    unittest.main()
