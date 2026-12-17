import importlib.util
import os
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-node115-gossip-reload-callsite-census"
sys.path.insert(0, str(ROOT / "tools"))
SPEC = importlib.util.spec_from_file_location("gossip_reload_callsite_census", PACKET / "verify.py")
VERIFY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VERIFY)


class GossipReloadCallsiteCensusTests(unittest.TestCase):
    def test_target_wide_census_and_relocation(self):
        result = VERIFY.verify()
        self.assertEqual(result["direct_calls"], ())
        self.assertEqual(result["slot_calls"], VERIFY.CALLS)
        self.assertEqual(result["entry_relocations"], ((VERIFY.SLOT, 8, VERIFY.ENTRY),))

    def test_call_encoding_mutation_is_rejected_by_target_pin(self):
        blob = bytearray(VERIFY.TARGET.read_bytes())
        sections, _ = VERIFY.unwind_index(bytes(blob))
        row = next(s for s in sections if s["name"] == ".text")
        offset = row["offset"] + VERIFY.CALLS[0] - row["address"]
        blob[offset] ^= 1
        with self.assertRaises(AssertionError):
            VERIFY.verify(bytes(blob))



class Node115GossipReloadCallsiteCensusExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-012-node115-gossip-reload-callsite-census', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _B(bytes):
            pass
        tool._exact_tables()
        with self.assertRaisesRegex(ValueError, 'must be exact bytes'):
            tool.verify(_B(b'x'))
        with self.assertRaisesRegex(ValueError, 'must be exact bytes'):
            tool.verify(1)



if __name__ == "__main__":
    unittest.main()
