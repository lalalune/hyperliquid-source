"""Static checks for primary agent pruning, issue #3914."""
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch


PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-001-node115-l1shared-low-main-prune"
SPEC = importlib.util.spec_from_file_location("main_prune_115", PACKET / "verify.py")
probe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(probe)


class MainPruneTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = json.loads((PACKET / "records.json").read_bytes())
        cls.elf = probe.Elf((probe.ROOT / "artifacts/node/115/hl-node").read_bytes())

    def test_complete_comparison(self):
        r = self.record
        self.assertEqual(probe.digest(self.elf.data), r["target_sha256"])
        target = self.elf.read(probe.START, probe.END - probe.START)
        self.assertEqual(target.hex(), r["target_hex"])
        source = (PACKET / "body.bin").read_bytes()
        self.assertEqual(source.hex(), r["compiled_hex"])
        result = probe.assess(source, target, r["compiled_start"], r["fields"])
        self.assertEqual(result, r["byte_comparison"])
        self.assertEqual(result["equal_non_relocation_bytes"], 1233)
        self.assertEqual(probe.mutations(r), 2538)
        for name, value in r["source_hashes"].items():
            self.assertEqual(probe.digest((PACKET / "probe" / name).read_bytes()), value)


    def test_import_identity(self):
        for va, name in [(0x64dfb50, "memcmp"), (0x64df568, "memmove"),
                         (0x63f0a50, "_Unwind_Resume")]:
            self.assertEqual(probe.imported(self.elf, va, name),
                             self.record["imports"][name]["target_slot"])
        with self.assertRaisesRegex(ValueError, "wrong dynamic symbol"):
            probe.imported(self.elf, 0x64df568, "memcmp")
        with patch.object(self.elf, "read", return_value=bytes(6)):
            with self.assertRaisesRegex(ValueError, "PLT jump"):
                probe.imported(self.elf, 0x63f0a50, "_Unwind_Resume")

    def test_changed_destination_and_record(self):
        r = self.record
        source = (PACKET / "body.bin").read_bytes()
        target = bytearray.fromhex(r["target_hex"])
        fields = r["fields"].copy()
        fields[0] = dict(fields[0], target_va=probe.INSERT)
        target[156:160] = (probe.INSERT - probe.START - 160).to_bytes(4, "little", signed=True)
        with self.assertRaises(ValueError):
            probe.assess(source, target, r["compiled_start"], fields)
