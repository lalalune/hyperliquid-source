"""Verify exact-extent alignment and negative controls for all three #115 dispatch switches."""
import csv
import importlib.util
import json
from pathlib import Path
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-dispatch-switches-aligned"
SPEC = importlib.util.spec_from_file_location("dispatch_switches_aligned_115", PACKET / "verify.py")
switches = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(switches)


class DispatchSwitchesAligned(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))["records"]
        cls.by_name = {r["name"]: r for r in cls.records}
        cls.raw = bytes.fromhex((PACKET / "rebuilt.hex").read_text(encoding='utf-8'))
        cls.targets = {}
        cls.sources = {}
        with switches.NODE.open("rb") as node:
            for r in cls.records:
                name = r["name"]
                cls.sources[name] = cls.raw[r["source_offset"]:r["source_offset"] + r["source_bytes"]]
                node.seek(r["file_offset"])
                cls.targets[name] = node.read(r["end"] - r["start"])

    def test_rebuild_and_trace_all_three_aligned_switches(self):
        switches.run(False)
        self.assertEqual(self.by_name["central"]["comparison"]["equal_non_relocation_bytes"], 2261)
        self.assertEqual(self.by_name["central"]["comparison"]["raw_equal_bytes"], 2355)
        self.assertTrue(self.by_name["central"]["comparison"]["relocation_qualified"])

        self.assertEqual(self.by_name["direct"]["source_bytes"], 4293)
        self.assertEqual(self.by_name["direct"]["comparison"]["equal_non_relocation_bytes"], 3896)
        self.assertEqual(self.by_name["direct"]["comparison"]["non_relocation_bytes"], 3901)
        self.assertEqual(self.by_name["direct"]["comparison"]["raw_equal_bytes"], 3916)
        self.assertEqual(
            self.by_name["direct"]["comparison"]["non_relocation_difference_offsets"],
            [0x334, 0x335, 0x336, 0x33a, 0x33b],
        )

        self.assertEqual(self.by_name["timed"]["source_bytes"], 4297)
        self.assertEqual(self.by_name["timed"]["comparison"]["equal_non_relocation_bytes"], 3900)
        self.assertEqual(self.by_name["timed"]["comparison"]["non_relocation_bytes"], 3905)
        self.assertEqual(self.by_name["timed"]["comparison"]["raw_equal_bytes"], 3942)
        self.assertEqual(
            self.by_name["timed"]["comparison"]["non_relocation_difference_offsets"],
            [0x320, 0x321, 0x322, 0x326, 0x327],
        )

    def test_target_identity_rejects_wrong_digest(self):
        with self.assertRaisesRegex(ValueError, "wrong #115 digest"):
            switches.read_target(self.targets["direct"])

    def test_opcode_mutation_detected_on_all_three_switches(self):
        for name in ("central", "direct", "timed"):
            with self.subTest(name=name):
                bad = bytearray(self.sources[name])
                bad[0] ^= 1
                result = switches.compare(bad, self.targets[name], self.by_name[name]["relocations"])
                self.assertIn(0, result["non_relocation_difference_offsets"])
                self.assertFalse(result["relocation_qualified"])

    def test_masked_operand_mutation_rejected_on_all_three_switches(self):
        probes = {
            "central": ["noop", "clock", "feature", "jump_table", "drop_in_place", "_Unwind_Resume"],
            "direct": ["slot16", "slot41", "slot63", "reassess_data", "jump_table", "drop_in_place"],
            "timed": ["slot16", "slot41", "slot63", "reassess_data", "jump_table", "drop_in_place"],
        }
        for name, methods in probes.items():
            refs = self.by_name[name]["relocations"]
            for method in methods:
                with self.subTest(name=name, method=method):
                    bad = bytearray(self.targets[name])
                    bad[next(r["offset"] for r in refs if r["method"] == method)] ^= 1
                    with self.assertRaisesRegex(ValueError, "operand binding"):
                        switches.check_operands(name, bytes(bad), refs)

    def test_recursion_destination_mutation_rejected(self):
        for name, rec_off in switches.RECURSION_OFFSETS.items():
            with self.subTest(name=name):
                bad = bytearray(self.targets[name])
                bad[rec_off] ^= 1
                with self.assertRaisesRegex(ValueError, "recursion destination mismatch"):
                    switches.check_operands(name, bytes(bad), self.by_name[name]["relocations"])

    def test_mid_instruction_arm_rejected(self):
        for name in ("central", "direct", "timed"):
            with self.subTest(name=name):
                rec = self.by_name[name]
                table = rec["table_va"]
                with switches.NODE.open("rb") as node:
                    node.seek(table)
                    entry = table + struct.unpack("<i", node.read(4))[0]
                code = switches.decode(self.targets[name], rec["start"])
                with self.assertRaisesRegex(ValueError, "bad arm edge"):
                    switches.walk(code, entry + 1)

    def test_native_stack_slots_and_spot_user_byte_without_translation(self):
        rows = list(csv.DictReader((PACKET / "arms.tsv").read_text(encoding='utf-8').splitlines(), delimiter="\t"))
        direct_code = switches.decode(self.sources["direct"], 0)
        # Arm 28: direct zero-extends low byte
        site28 = next(r for r in rows if r["switch"] == "direct" and r["index"] == "28")
        path28 = switches.walk(direct_code, int(site28["source_arm_offset"], 0))[2]
        self.assertEqual(switches.preparation(path28, 28)[0], ("movzx", "esi, byte ptr [r12 + 8]"))
        # Arm 41: native [rsp + 0xf0] / [rsp + 0x100] with zero stack-coloring rewrites
        site41 = next(r for r in rows if r["switch"] == "direct" and r["index"] == "41")
        path41 = switches.walk(direct_code, int(site41["source_arm_offset"], 0))[2]
        ops41 = [op for _, op in switches.preparation(path41, 41)]
        self.assertTrue(any("[rsp + 0x100]" in op for op in ops41))
        self.assertTrue(any("[rsp + 0xf0]" in op for op in ops41))
        # Arm 63: native [rsp] / [rsp + 0x10] with zero stack-coloring rewrites
        site63 = next(r for r in rows if r["switch"] == "direct" and r["index"] == "63")
        path63 = switches.walk(direct_code, int(site63["source_arm_offset"], 0))[2]
        ops63 = [op for _, op in switches.preparation(path63, 63)]
        self.assertTrue(any("[rsp + 0x10]" in op for op in ops63))
        self.assertTrue(any("rcx, rsp" == op for op in ops63))
