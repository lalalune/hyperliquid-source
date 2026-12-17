"""Independent verification and negative controls for RE-001 (#3906) foundation zero-peeking relocations."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = ROOT / "research/work-items/RE-001-i3906-foundation-relocations"
sys.path.insert(0, str(ROOT / "tools"))

import byte_progress  # noqa: E402
import verify_packets  # noqa: E402

_SPEC = importlib.util.spec_from_file_location("foundation_relocs_115", PACKET_DIR / "rebuild.py")
if _SPEC is None or _SPEC.loader is None:
    raise RuntimeError("Failed to load RE-001-i3906-foundation-relocations/rebuild.py")
mod = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(mod)


class FoundationI3906Relocations115Tests(unittest.TestCase):
    def test_manifest_integrity(self):
        entries = verify_packets.parse_manifest(PACKET_DIR / "MANIFEST.sha256")
        self.assertGreaterEqual(len(entries), 5)
        for expected, rel in entries:
            p = PACKET_DIR / rel
            self.assertTrue(p.is_file(), f"Missing manifest file: {rel}")
            actual = hashlib.sha256(p.read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"Digest mismatch for {rel}")

    def test_deterministic_zero_peeking_rebuild_and_negative_controls(self):
        placed_raw, rejected_raw, comparison, _delta = mod.run_placement(
            ROOT, ROOT / "research/byte-windows.json"
        )
        comp_bytes = (json.dumps(comparison, indent=2) + "\n").encode("utf-8")

        self.assertEqual(placed_raw, (PACKET_DIR / "placed.bin").read_bytes())
        self.assertEqual(rejected_raw, (PACKET_DIR / "rejected.bin").read_bytes())
        self.assertEqual(comp_bytes, (PACKET_DIR / "comparison.json").read_bytes())

        s = comparison["summary"]
        self.assertEqual(s["prediction_mismatches"], 0)
        self.assertEqual(s["eligible_windows"], 52)
        self.assertEqual(s["upgraded_windows"], 52)
        self.assertEqual(s["newly_raw_equal_windows"], 3)
        self.assertEqual(s["newly_raw_equal_bytes"], 187)
        self.assertEqual(s["placed_relocations"], 197)
        self.assertEqual(s["surviving_relocations"], 375)
        self.assertEqual(s["raw_equal_gain_bytes"], 779)
        ctrl = s["controls"]
        self.assertEqual(ctrl["reversibility_ok"], 52)
        self.assertEqual(ctrl["shift8_rejected"], 197)
        self.assertEqual(ctrl["bitflip_rejected"], 52)

    def test_newly_raw_equal_windows_match_target_bytes_without_masks(self):
        comp = json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8"))
        placed = (PACKET_DIR / "placed.bin").read_bytes()
        blob = (ROOT / mod.TARGET_REL).read_bytes()
        secs = {s["name"]: s for s in mod.sections(blob)}
        delta = secs[".text"]["offset"] - secs[".text"]["address"]

        raw_eq = [r for r in comp["records"] if r["raw_equal"]]
        self.assertEqual(
            {r["id"] for r in raw_eq},
            {"node115-fp-w4-1534270", "node115-fp-w4-1544470", "node115-fp-w4-15472b0"},
        )
        for r in raw_eq:
            self.assertEqual(r["relocations"], [])
            p_bytes = placed[r["placed_offset"] : r["placed_offset"] + r["bytes"]]
            t_bytes = blob[r["start"] + delta : r["end"] + delta]
            self.assertEqual(p_bytes, t_bytes)
            res = byte_progress.compare(t_bytes, p_bytes, [])
            self.assertTrue(res["raw_equal"])
            self.assertTrue(res["relocation_qualified"])


if __name__ == "__main__":
    unittest.main()
