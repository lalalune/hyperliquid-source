"""Independent verification and negative controls for RE-001 (#3906) foundation Wave 2 zero-peeking relocations."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = ROOT / "research/work-items/RE-001-i3906-foundation-relocations-wave2"
sys.path.insert(0, str(ROOT / "tools"))

import byte_progress  # noqa: E402
import verify_packets  # noqa: E402

_SPEC = importlib.util.spec_from_file_location("foundation_relocs_wave2_115", PACKET_DIR / "rebuild.py")
if _SPEC is None or _SPEC.loader is None:
    raise RuntimeError("Failed to load RE-001-i3906-foundation-relocations-wave2/rebuild.py")
mod = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(mod)


class FoundationI3906RelocationsWave2115Tests(unittest.TestCase):
    def test_manifest_integrity(self):
        entries = verify_packets.parse_manifest(PACKET_DIR / "MANIFEST.sha256")
        self.assertEqual({rel.strip().lstrip('*') for _, rel in entries}, {'README.md', 'comparison.json', 'inputs.json', 'placed.bin', 'rebuild.py', 'rejected.bin'})
        for expected, rel in entries:
            p = PACKET_DIR / rel
            self.assertTrue(p.is_file(), f"Missing manifest file: {rel}")
            actual = hashlib.sha256(p.read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"Digest mismatch for {rel}")

    def test_deterministic_zero_peeking_rebuild_and_negative_controls(self):
        placed_raw, rejected_raw, comparison = mod.run_placement(ROOT)
        comp_bytes = (json.dumps(comparison, indent=2) + "\n").encode("utf-8")

        self.assertEqual(placed_raw, (PACKET_DIR / "placed.bin").read_bytes())
        self.assertEqual(rejected_raw, (PACKET_DIR / "rejected.bin").read_bytes())
        self.assertEqual(comp_bytes, (PACKET_DIR / "comparison.json").read_bytes())

        s = comparison["summary"]
        self.assertEqual(s["prediction_mismatches"], 0)
        self.assertEqual(s["candidate_windows"], 156)
        self.assertEqual(s["upgraded_windows"], 130)
        self.assertEqual(s["upgraded_bytes"], 181797)
        self.assertEqual(s["placed_relocations"], 4065)
        self.assertEqual(s["surviving_relocations"], 1667)
        self.assertEqual(s["raw_equal_gain_bytes"], 17054)
        ctrl = s["controls"]
        self.assertEqual(ctrl["reversibility_ok"], 130)
        self.assertEqual(ctrl["shift8_rejected"], 4065)
        self.assertEqual(ctrl["bitflip_rejected"], 130)

    def test_disjoint_from_wave1_and_heldout_anchors_never_self_predicted(self):
        w1 = json.loads((ROOT / "research/work-items/RE-001-i3906-foundation-relocations/comparison.json").read_text(encoding="utf-8"))
        w2 = json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8"))
        w1_ids = {r["id"] for r in w1["records"]}
        w2_ids = {r["id"] for r in w2["records"]}
        self.assertEqual(w1_ids & w2_ids, set())

        anchor_ids = {a["anchor_id"] for a in w2["anchors"]}
        for r in w2["records"]:
            if r["id"] in anchor_ids:
                for p in r["placed"]:
                    self.assertNotEqual(p["rule"], "cgu_band_heldout_anchor")

        # The lsr table was read from this function and must not score it.
        lsr = json.loads((ROOT / "research/work-items/RE-001-node115-lock-scope-references/comparison.json").read_bytes())
        source, = [r for r in w2["records"] if r["start"] == lsr["anchor"]]
        self.assertEqual({p["rule"] for p in source["placed"]}, {"tlto_exact"})
        # These Location values were read through the target operand.
        masked = {(r["start"], f["offset"]) for r in w2["records"] for f in r["relocations"]}
        self.assertLessEqual({(0x15027D0, 263), (0x1562300, 75), (0x1563D10, 617)}, masked)
        self.assertNotIn("panic_loc_unique", w2["summary"].get("rules", {}))
        self.assertNotIn("panic_loc_unique", {p["rule"] for r in w2["records"] for p in r["placed"]})

        placed = (PACKET_DIR / "placed.bin").read_bytes()
        blob = (ROOT / mod.TARGET_REL).read_bytes()
        secs = {s["name"]: s for s in mod.sections(blob)}
        delta = secs[".text"]["offset"] - secs[".text"]["address"]
        for r in w2["records"]:
            p_bytes = placed[r["placed_offset"] : r["placed_offset"] + r["bytes"]]
            t_bytes = blob[r["start"] + delta : r["end"] + delta]
            res = byte_progress.compare(p_bytes, t_bytes, r["relocations"])
            self.assertTrue(res["relocation_qualified"])
            self.assertEqual(res["raw_equal_bytes"], r["raw_equal_bytes_after"])


if __name__ == "__main__":
    unittest.main()
