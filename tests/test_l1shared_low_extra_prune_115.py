"""Offline corruption controls for the extra-agent closure, node #115 / #3914."""
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-001-node115-l1shared-low-extra-prune"
SPEC = importlib.util.spec_from_file_location("extra_prune_115", PACKET / "verify.py")
probe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(probe)


class ExtraPruneTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = json.loads((PACKET / "records.json").read_bytes())
        cls.elf = probe.Elf((probe.ROOT / "artifacts/node/115/hl-node").read_bytes())

    def test_complete_comparison_and_mutations(self):
        r = self.record
        self.assertEqual(probe.digest(self.elf.data), r["target_sha256"])
        target = self.elf.read(probe.START, probe.END - probe.START)
        self.assertEqual(target.hex(), r["target_hex"])
        source = (PACKET / "body.bin").read_bytes()
        self.assertEqual(source.hex(), r["compiled_hex"])
        self.assertEqual(probe.assess(source, target, r["compiled_start"], r["fields"]), r["byte_comparison"])
        self.assertEqual(r["byte_comparison"]["equal_non_relocation_bytes"], 936)
        self.assertEqual(probe.mutations(r), 1980)
        for name, value in r["source_hashes"].items():
            self.assertEqual(probe.digest((PACKET / "probe" / name).read_bytes()), value)

    def test_import_identity(self):
        for va, name in [(0x64df568, "memmove"), (0x63f0a50, "_Unwind_Resume")]:
            self.assertEqual(probe.imported(self.elf, va, name), self.record["imports"][name]["target_slot"])
        with self.assertRaisesRegex(ValueError, "wrong dynamic symbol"):
            probe.imported(self.elf, 0x64df568, "memcmp")
        with patch.object(self.elf, "read", return_value=bytes(6)):
            with self.assertRaisesRegex(ValueError, "PLT jump"):
                probe.imported(self.elf, 0x63f0a50, "_Unwind_Resume")

    def test_redirected_callee_and_record_are_rejected(self):
        r = self.record
        source = (PACKET / "body.bin").read_bytes()
        target = bytearray.fromhex(r["target_hex"])
        fields = r["fields"].copy()
        fields[0] = dict(fields[0], target_va=probe.FOLD)
        target[36:40] = (probe.FOLD - probe.START - 40).to_bytes(4, "little", signed=True)
        with self.assertRaisesRegex(ValueError, "operand destination"):
            probe.assess(source, target, r["compiled_start"], fields)

    def test_growth_got_cannot_be_substituted(self):
        # The target slot must resolve through RELATIVE to the address grower;
        # redirecting it to the allocator is rejected before inspecting a helper.
        with patch.object(self.elf, "relative", return_value=0x635de30):
            with self.assertRaisesRegex(ValueError, "target GOT identity"):
                probe.helper(None, self.elf, 1, 48, probe.GROW, "RawVec8grow_one17h", [])

    def test_compiled_symbol_or_relocation_kind_cannot_be_substituted(self):
        r = self.record
        for index in range(len(r["fields"])):
            for change in [{"symbol": "unrelated_callee"}, {"addend": 0}, {"width": 8}]:
                fields = r["fields"].copy()
                fields[index] = dict(fields[index], **change)
                with self.assertRaises(ValueError):
                    probe.assess(bytes.fromhex(r["compiled_hex"]), bytes.fromhex(r["target_hex"]),
                                 r["compiled_start"], fields)
