"""Offline #115 EVM provider change and address refresh controls."""
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-alt-provider-spec"
M = runpy.run_path(str(PACKET / "replay.py"))


class ProviderSpec(unittest.TestCase):
    def test_exact_fdes_and_shift_controls(self):
        report = M["replay"]()
        self.assertEqual([(r["start"], r["end"], r["fields"], len(r["before_differences"]))
                          for r in report["records"]],
                         [(0x3879900, 0x3879d1e, 71, 261), (0x38be4a0, 0x38be7f6, 67, 234)])
        self.assertEqual(report["bindings"]["_rjem_sdallocx"], 0x64df4a0)

    def test_constructor_addend_conflict(self):
        ctor = json.loads((PACKET / "compiler.json").read_bytes())[str(M["CTOR"])]
        ctor["fields"][3]["addend"] += 8
        v = M["V"]
        target = v["Target"]((ROOT / v["TARGET_REL"]).read_bytes())
        with self.assertRaisesRegex(ValueError, "conflicting constructor bindings"):
            M["bindings"](target, ctor)

    def test_shared_slots_still_compare_the_original_spec_bytes(self):
        code = (PACKET / "linked.bin").read_bytes()[:1054]
        self.assertEqual(code[12:19].hex(), "0fb66f084038eb")
        self.assertEqual(code[0x3c1:0x3c7].hex(), "4038eb0f95c0")
