"""Verify zero-peeking relocation placements for uncovered node #115 action-wire windows (#3912)."""
import importlib.util
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-i3912-action-wire-remaining-relocations"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402

SPEC = importlib.util.spec_from_file_location("aw_rem_reloc_115", PACKET / "rebuild.py")
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


class ActionWireRemainingRelocationsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.placed, cls.rejected, cls.comp, cls.delta = mod.run_placement(ROOT)
        cls.comp_bytes = (json.dumps(cls.comp, indent=2) + "\n").encode("utf-8")
        cls.delta["evidence_sha256"] = {
            f"{mod.PACKET_REL}/comparison.json": mod.sha256_bytes(cls.comp_bytes),
            f"{mod.PACKET_REL}/placed.bin": mod.sha256_bytes(cls.placed),
        }

    def test_committed_artifacts_match_fresh_blind_derivation(self):
        self.assertEqual((PACKET / "placed.bin").read_bytes(), self.placed)
        self.assertEqual((PACKET / "rejected.bin").read_bytes(), self.rejected)
        self.assertEqual((PACKET / "comparison.json").read_bytes(), self.comp_bytes)
        s = self.comp["summary"]
        self.assertGreaterEqual(s["upgraded_windows"], 390)
        self.assertGreaterEqual(s["newly_full_raw_equal_windows"], 260)
        self.assertEqual(s["rejected_predictions"], 0)
        self.assertEqual(s["placed_slots"], s["proposed_slots"])
        # Strictly disjoint from RE-005-i3912-action-wire-peer-relocations
        excluded = mod.load_peer_excluded_starts(ROOT)
        placed_starts = {r["start"] for r in self.comp["records"]}
        self.assertFalse(placed_starts & excluded)

    def test_staged_byte_progress_load_coverage_passes(self):
        cov = mod.stage_check(ROOT, self.delta)
        aw = cov["components"]["action-wire"]
        self.assertGreaterEqual(aw["raw_equal_windows"], 261)
        # Other packets register explicitly partial windows (residual differences in
        # their own evidence); every window of this packet must be qualified.
        unqualified = [w for w in cov["windows"]
                       if w["component"] == "action-wire" and not w["relocation_qualified"]]
        own = {(w["start"], w["end"]) for w in self.delta["windows"]}
        self.assertFalse({(w["start"], w["end"]) for w in unqualified} & own)
        # A window may lose qualification only under this explicit label.
        self.assertEqual([w["id"] for w in unqualified if "unmatched same-extent candidate" not in w["label"]], [])

    def test_negative_controls_shift_bitflip_and_wrong_digest(self):
        # 1. Reversibility and shift/bitflip counters
        nc = self.comp["negative_controls"]
        s = self.comp["summary"]
        self.assertEqual(nc["reversibility_verified"], s["upgraded_windows"])
        self.assertEqual(nc["shift_plus8_rejected"], s["placed_slots"])
        self.assertEqual(nc["bitflip_rejected"], s["upgraded_windows"])

        # 2. Direct unmasked bit-flip fails raw_equal on a newly 100% raw-equal window
        rec = next(r for r in self.comp["records"] if r["raw_equal"])
        body = bytearray(self.placed[rec["source_offset"] : rec["source_offset"] + rec["bytes"]])
        body[0] ^= 1
        blob, secs = mod.parse_target(ROOT)
        tx = secs[".text"]
        off = tx["offset"] + rec["start"] - tx["address"]
        target = blob[off : off + rec["bytes"]]
        res = bp.compare(bytes(body), target, [])
        self.assertFalse(res["raw_equal"])
        self.assertFalse(res["relocation_qualified"])

        # 3. Direct +8B destination shift fails on placed slot
        pf = rec["placed_fields"][0]
        bad_disp = struct.pack("<i", pf["destination"] + 8 + pf["addend"] - (rec["start"] + pf["offset"]))
        self.assertNotEqual(bad_disp, target[pf["offset"] : pf["offset"] + 4])


if __name__ == "__main__":
    unittest.main()
