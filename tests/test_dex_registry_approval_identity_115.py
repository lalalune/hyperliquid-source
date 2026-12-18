#!/usr/bin/env python3
"""Repository test for the documented node #115 DEX approval near miss."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-007-node115-dex-registry-approval-identity"
SPEC = importlib.util.spec_from_file_location("dex_approval_identity", PACKET / "verify.py")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class DexRegistryApprovalIdentity115(unittest.TestCase):
    def test_near_miss_is_pinned_and_never_promoted(self):
        data = MODULE.TARGET_PATH.read_bytes()
        target = MODULE.target_body(data)
        candidate = (PACKET / "candidate.bin").read_bytes()
        doc = json.loads((PACKET / "records.json").read_text())
        fdes = MODULE.load_fde_map()
        MODULE.verify_records(doc, candidate, target, fdes)
        self.assertEqual((len(target), len(candidate)), (433, 435))
        self.assertFalse(doc["comparison"]["relocation_qualified"])
        self.assertFalse(doc["comparison"]["registered_window"])
        self.assertFalse(doc["comparison"]["identity_credit"])
        self.assertEqual(MODULE.self_test(doc, candidate, target, fdes), 18)
        self.assertEqual((PACKET / "target.disasm").read_text(), MODULE.disassembly(target))
        self.assertEqual((PACKET / "candidate.disasm").read_text(), MODULE.disassembly(candidate))


if __name__ == "__main__":
    unittest.main()
