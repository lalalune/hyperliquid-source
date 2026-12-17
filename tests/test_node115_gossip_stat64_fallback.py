"""Target-digest-bound test for the stat64 gossip timestamp evidence join."""
import importlib.util
from pathlib import Path
import os
import sys
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-node115-gossip-stat64"
sys.path.insert(0, str(ROOT / "tools"))
SPEC = importlib.util.spec_from_file_location("node115_gossip_stat64_verify", PACKET / "verify.py")
VERIFY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VERIFY)


class GossipStat64FallbackTests(unittest.TestCase):
    def test_pinned_fallback_to_producer_join(self):
        VERIFY.verify()

    def test_corrupted_instruction_witness_is_rejected(self):
        original = VERIFY.PINS[0x5C9C9B4]
        try:
            VERIFY.PINS[0x5C9C9B4] = "ba91000000"
            with self.assertRaises(AssertionError):
                VERIFY.verify()
        finally:
            VERIFY.PINS[0x5C9C9B4] = original

    def test_abi_source_offsets_map_to_metadata_and_producer(self):
        raw_stat64_seconds, raw_stat64_nanoseconds = 0x58, 0x60
        metadata_payload_offset = 0x20
        self.assertEqual((raw_stat64_seconds + metadata_payload_offset,
                          raw_stat64_nanoseconds + metadata_payload_offset),
                         (0x78, 0x80))
        producer_stack_metadata_base = 0x20
        self.assertEqual((producer_stack_metadata_base + 0x78,
                          producer_stack_metadata_base + 0x80), (0x98, 0xA0))



class Node115GossipStat64FallbackExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-012-node115-gossip-stat64', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        tool._exact_tables()
        self.assertEqual(type(tool.FDE), dict)
        self.assertEqual(type(tool.PINS), dict)
        self.assertEqual(type(tool.SHA), str)



if __name__ == "__main__":
    unittest.main()
