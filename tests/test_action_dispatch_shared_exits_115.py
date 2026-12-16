import os
"""RE-010. The three shared exits retain the original build's full relocation records."""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-010-node115-shared-handler-exits"
SPEC = importlib.util.spec_from_file_location("handler_exits_115", HERE / "verify.py")
h = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(h)


class SharedExits(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = h.d.read_target(h.d.NODE.read_bytes())
        cls.rows = json.loads((HERE / "records.json").read_text())["records"]
        cls.raw = bytes.fromhex((HERE / "rebuilt.hex").read_text())

    def pairs(self):
        for row in self.rows:
            index = row["index"]
            mod, _, start, size = h.ROUTES[index]
            orig, = [r for r in h.comparison_inputs(mod)["records"] if r["start"] == start]
            prev = bytes.fromhex((mod.HERE / "rebuilt.hex").read_text())
            def read(item, data):
                pos = item["source_offset"]
                return item["source_symbol"], data[pos:pos+size], item["relocations"]
            at = self.image.offset(start)
            yield index, read(orig, prev), read(row, self.raw), self.image.blob[at:at+size], orig

    def test_complete_wrappers_and_previous_differences(self):
        h.verify()
        self.assertEqual({r["index"]: len(r["changed_offsets"]) for r in self.rows},
                         {2: 77, 65: 6, 90: 5})
        self.assertEqual(len(self.raw), 1595 + 1233 + 1211)
        self.assertEqual(sum(len(r["relocations"]) for r in self.rows), 48)
        self.assertEqual(sum(r["comparison"]["equal_non_relocation_bytes"]
                             for r in self.rows), 1531 + 1165 + 1151)

    def test_branch_destinations(self):
        for index, prev, new, target, old in self.pairs():
            for at in {2: [0x229, 0x22e], 90: [0x439, 0x267], 65: [0x1a8, 0x1aa]}[index]:
                code = bytearray(new[1])
                code[at] ^= 1
                with self.subTest(index=index, offset=at), self.assertRaises(ValueError):
                    h.check(index, prev, (new[0], bytes(code), new[2]), target, old)

    def test_call_and_data_targets(self):
        for index, prev, new, target, old in self.pairs():
            for field in new[2]:
                bad = bytearray(target)
                bad[field["offset"]] ^= 1
                with self.subTest(index=index, field=field), self.assertRaises(ValueError):
                    h.check(index, prev, new, bytes(bad), old)

    def test_mask_and_body_drift(self):
        for index, prev, new, target, old in self.pairs():
            for name, value in [("offset", 1), ("kind", 9), ("symbol", "unknown"), ("width", 8)]:
                fields = deepcopy(new[2])
                fields[0][name] = value
                with self.assertRaisesRegex(ValueError, "changed symbol or relocation"):
                    h.check(index, prev, (new[0], new[1], fields), target, old)
            corrupt = bytearray(new[1])
            corrupt[0] ^= 1
            with self.assertRaisesRegex(ValueError, "compiler delta"):
                h.check(index, prev, (new[0], bytes(corrupt), new[2]), target, old)



class ActionDispatchSharedExits115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-010-node115-shared-handler-exits', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _S(str):
            pass
        class _B(bytes):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.load(_S('evm-handlers'))
        with self.assertRaises(ValueError):
            tool.edges(True, _B(b'\xc3'))
        with self.assertRaises(ValueError):
            tool.verify(write=1)
        self.assertEqual(tool.options(tool.evm), ['-Cllvm-args=--disable-branch-fold'])

