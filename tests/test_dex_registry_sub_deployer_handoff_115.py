import os
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/dex-registry-sub-deployer-handoff-115"
TARGET = ROOT / "artifacts/node/115/hl-node"
SPEC = importlib.util.spec_from_file_location("sub_deployer_handoff_verify", PACKET / "verify.py")
VERIFY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VERIFY)
verify_bytes = VERIFY.verify_bytes


class SubDeployerHandoffTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = TARGET.read_bytes()
        cls.records = json.loads((PACKET / "records.json").read_text())

    def test_pinned_handoff_path(self):
        result = verify_bytes(self.data, self.records)
        self.assertEqual(result["result"], "PASS")
        self.assertEqual(result["fde_bodies"], 18)
        self.assertEqual(result["instruction_anchors"], 39)

    def test_wrong_target_bytes_are_rejected(self):
        changed = bytearray(self.data)
        changed[-1] ^= 1
        with self.assertRaisesRegex(ValueError, "target digest mismatch"):
            verify_bytes(bytes(changed), self.records)

    def test_wrong_fde_hash_is_rejected(self):
        records = copy.deepcopy(self.records)
        records["copies"][0]["functions"]["loop"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "FDE byte hash mismatch"):
            verify_bytes(self.data, records)

    def test_wrong_call_target_anchor_is_rejected(self):
        records = copy.deepcopy(self.records)
        records["anchors"][1]["target"] = "0x2ce6f91"
        with self.assertRaisesRegex(ValueError, "direct target mismatch"):
            verify_bytes(self.data, records)



class DexRegistrySubDeployerHandoff115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'dex-registry-sub-deployer-handoff-115', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _B(bytes):
            pass
        class _D(dict):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.verify_bytes(_B(b'x'), _D({}))



if __name__ == "__main__":
    unittest.main()
