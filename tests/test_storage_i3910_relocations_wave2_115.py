"""Verification tests for RE-009-i3910-storage-relocations-wave2 (Node #115)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / "research/work-items/RE-009-i3910-storage-relocations-wave2"
WAVE1_DIR = REPO_ROOT / "research/work-items/RE-009-i3910-storage-relocations-raw-equal"
TARGET_BIN = REPO_ROOT / "artifacts/node/115/hl-node"


def _load_rebuild():
    spec = importlib.util.spec_from_file_location("re009_storage_relocs_wave2", PACKET_DIR / "rebuild.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestStorageI3910RelocationsWave2(unittest.TestCase):
    def test_manifest_and_disjoint_from_wave1(self) -> None:
        manifest = PACKET_DIR / "MANIFEST.sha256"
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3910-storage-relocations-wave2/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'comparison.json', 'placed.bin', 'rebuild.py'])
        self.assertTrue(manifest.is_file(), "MANIFEST.sha256 missing")
        lines = [ln.strip() for ln in manifest.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertGreaterEqual(len(lines), 4)
        for line in lines:
            expected_sha, name = line.split(None, 1)
            actual_sha = hashlib.sha256((PACKET_DIR / name).read_bytes()).hexdigest()
            self.assertEqual(actual_sha, expected_sha, f"Manifest digest mismatch for {name}")

        comp = json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8"))
        self.assertEqual(comp["windows_total"], 22)
        self.assertEqual(comp["windows_raw_equal"], 22)
        self.assertEqual(comp["bytes_total"], 7704)
        self.assertEqual(comp["placed_raw_equal_bytes"], 7704)
        self.assertEqual(comp["relocations_placed_total"], 277)

        if (WAVE1_DIR / "comparison.json").is_file():
            w1 = json.loads((WAVE1_DIR / "comparison.json").read_text(encoding="utf-8"))
            w1_ids = {r["id"] for r in w1["records"]}
            w2_ids = {r["id"] for r in comp["records"]}
            self.assertEqual(w1_ids & w2_ids, set(), "Wave 2 must be strictly disjoint from Wave 1")

    def test_fresh_zero_peeking_rebuild_and_negative_controls(self) -> None:
        if not TARGET_BIN.is_file() or TARGET_BIN.stat().st_size < 10_000_000:
            self.skipTest("Node #115 target binary not hydrated")

        mod = _load_rebuild()
        placed_bin, comparison = mod.build_packet(REPO_ROOT)

        self.assertEqual(placed_bin, (PACKET_DIR / "placed.bin").read_bytes())
        expected_comp = (json.dumps(comparison, indent=2) + "\n").encode("utf-8")
        self.assertEqual(expected_comp, (PACKET_DIR / "comparison.json").read_bytes())

        self.assertEqual(comparison["windows_raw_equal"], 22)
        self.assertEqual(comparison["placed_raw_equal_bytes"], 7704)
        self.assertGreater(comparison["raw_equal_gain_bytes"], 1000)

        nc = comparison["negative_controls"]
        self.assertEqual(nc["reloc_shift_plus_8_rejected"], 277)
        self.assertEqual(nc["reloc_shift_plus_8_total"], 277)
        self.assertEqual(nc["jt_shift_plus_4_rejected"], 2)
        self.assertEqual(nc["jt_shift_plus_4_total"], 2)
        self.assertEqual(nc["body_bitflip_rejected"], 22)
        self.assertEqual(nc["body_bitflip_total"], 22)
        self.assertEqual(nc["reversal_to_prior_source_ok"], 22)
        self.assertEqual(nc["reversal_to_prior_source_total"], 22)


if __name__ == "__main__":
    unittest.main()
