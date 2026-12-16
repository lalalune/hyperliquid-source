"""Check the RE-010 router build and mutations that byte masks alone would miss."""
import os
import csv
import importlib.util
import json
from pathlib import Path
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-dispatch-switches"
SPEC = importlib.util.spec_from_file_location("dispatch_switches_115", PACKET / "verify.py")
switches = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(switches)


class DispatchSwitches(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = json.loads((PACKET / "records.json").read_text())["records"]
        cls.central = cls.records[0]
        cls.raw = bytes.fromhex((PACKET / "rebuilt.hex").read_text())
        cls.source = cls.raw[:cls.central["source_bytes"]]
        with switches.NODE.open("rb") as node:
            node.seek(cls.central["file_offset"])
            cls.target = node.read(cls.central["end"] - cls.central["start"])

    def test_rebuild_and_trace_all_tables(self):
        switches.run(False)
        self.assertEqual(self.central["comparison"]["equal_non_relocation_bytes"], 2261)
        self.assertEqual(self.central["comparison"]["raw_equal_bytes"], 2355)
        self.assertEqual([r["comparison"] for r in self.records[1:]], ["extent-mismatch"] * 2)

    def test_target_identity(self):
        with self.assertRaisesRegex(ValueError, "wrong #115 digest"):
            switches.read_target(self.target)

    def test_wrong_opcode_fails_even_with_all_relocations(self):
        bad = bytearray(self.source)
        bad[0] ^= 1
        result = switches.compare(bad, self.target, self.central["relocations"])
        self.assertEqual(result["non_relocation_difference_offsets"], [0])
        self.assertFalse(result["relocation_qualified"])

    def test_wrong_masked_call_still_fails_operand_check(self):
        refs = self.central["relocations"]
        for name in ["noop", "clock", "feature", "jump_table", "release", "_Unwind_Resume"]:
            with self.subTest(name=name):
                bad = bytearray(self.target)
                bad[next(r["offset"] for r in refs if r["method"] == name)] ^= 1
                self.assertTrue(switches.compare(self.source, bad, refs)["relocation_qualified"])
                with self.assertRaisesRegex(ValueError, "operand binding"):
                    switches.check_central(bad, refs)

    def test_mid_instruction_arm_rejected(self):
        base = self.central["start"]
        table = self.central["table_va"]
        with switches.NODE.open("rb") as node:
            # Both .rodata virtual addresses and file offsets start at the same value.
            node.seek(table)
            entry = table + struct.unpack("<i", node.read(4))[0]
        code = switches.decode(self.target, base)
        self.assertIsNotNone(switches.walk(code, entry)[0])
        with self.assertRaisesRegex(ValueError, "bad arm edge"):
            switches.walk(code, entry + 1)

    def test_spot_user_low_byte_is_significant(self):
        direct = self.records[1]
        offset = direct["source_offset"]
        code = self.raw[offset:offset + direct["source_bytes"]]
        rows = csv.DictReader((PACKET / "arms.tsv").read_text().splitlines(), delimiter="\t")
        site = next(row for row in rows if row["switch"] == "direct" and row["index"] == "28")
        path = switches.walk(switches.decode(code, 0), int(site["source_arm_offset"], 0))[2]
        self.assertEqual(switches.preparation(path, 28, True)[0], ("movzx", "esi, byte ptr [r12 + 8]"))



class ActionDispatchSwitches115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-010-node115-dispatch-switches', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _S(str):
            pass
        class _B(bytes):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.digest(_B(b'x'))
        with self.assertRaises(ValueError):
            tool.require(1, _S('x'))
        with self.assertRaises(ValueError):
            tool.decode(_B(b'\xc3'), True)
        with self.assertRaises(ValueError):
            tool.run(1)
        self.assertEqual(sorted(tool.decode(b'\xc3', 0)), [0])
        self.assertIsNone(tool.require(True, 'x'))

