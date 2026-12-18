#!/usr/bin/env python3
"""Repository replay tests for node #115 DEX entry-spill negative evidence."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-007-node115-dex-entry-spill-negative"
SPEC = importlib.util.spec_from_file_location("dex_entry_spill_negative", PACKET / "verify.py")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class DexEntrySpillNegative115(unittest.TestCase):
    def test_replay_pins_complete_unmatched_evidence(self):
        bundle = MODULE.load_bundle()
        MODULE.verify_bundle(bundle)
        comparison = bundle["doc"]["comparison"]
        self.assertEqual((len(bundle["target"]), len(bundle["candidate"])), (433, 423))
        self.assertEqual(comparison["extent_delta"], -10)
        self.assertEqual(comparison["instruction_count"], 103)
        self.assertEqual(len(bundle["instructions"]["entries"]), 103)
        self.assertTrue(comparison["mnemonic_sequence_equal"])
        self.assertEqual(bundle["variants"]["candidate_count"], 36)
        self.assertEqual(len(bundle["variants"]["compile_rejected"]), 1)
        for field in ("relocation_qualified", "registered_window", "identity_credit", "gate_credit", "progress_credit"):
            self.assertFalse(comparison[field])
        self.assertIsNone(comparison["raw_equal_bytes"])
        self.assertIsNone(comparison["normalized_equal_bytes"])

    def test_corruption_controls_reject_drift_and_false_credit(self):
        self.assertEqual(MODULE.self_test(), 32)


if __name__ == "__main__":
    unittest.main()
