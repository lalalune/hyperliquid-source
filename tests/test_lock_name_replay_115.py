"""Keep checkout-local Rust symbols bound to the same verified node #115 functions."""
import copy
import gzip
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-lock-name"
verify = runpy.run_path(str(PACKET / "rebuild.py"))["verify_replay"]


class LockNameReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original = json.loads((PACKET / "comparison.json").read_bytes())
        cls.second = json.loads(gzip.decompress((PACKET / "second-checkout.json.gz").read_bytes()))

    def test_independent_checkout(self):
        self.assertNotEqual(self.original, self.second)
        verify(self.original, self.second)

    def test_rejects_swapped_debug_callbacks(self):
        record = copy.deepcopy(self.second)
        record["fields"][1]["source_symbol"] = record["fields"][3]["source_symbol"]
        with self.assertRaises(ValueError):
            verify(self.original, record)

    def test_rejects_unwind_instruction_and_registry_operand_changes(self):
        record = copy.deepcopy(self.second)
        unwind = record["windows"][0]["unwind"]
        original = bytes.fromhex(unwind["source_fde"])
        unwind["source_fde"] = (original[:-4] + bytes([original[-4] ^ 1]) + original[-3:]).hex()
        with self.assertRaises(ValueError):
            verify(self.original, record)
        record = copy.deepcopy(self.second)
        record["windows"][0]["edges"][0]["operand"] = "0x64f0130"
        with self.assertRaises(ValueError):
            verify(self.original, record)
