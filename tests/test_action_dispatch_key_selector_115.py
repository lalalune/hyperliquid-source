"""RE-010. The selector still has an instruction-order difference at UsdSend."""
import importlib.util
import json
from pathlib import Path
import unittest
import os

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-key-selector"
SPEC = importlib.util.spec_from_file_location("key_selector_115", PACKET / "verify.py")
selector = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(selector)


class KeySelector(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rec = json.loads((PACKET / "records.json").read_text())
        cls.body = bytes.fromhex((PACKET / "rebuilt.hex").read_text())
        with selector.d.NODE.open("rb") as node:
            node.seek(cls.rec["file_offset"])
            cls.target = node.read(selector.SIZE)
        cls.offsets = cls.rec["target_table_offsets"]
        cls.args = cls.body, cls.rec["source_table_offsets"], cls.rec["relocations"]

    def test_rebuild_and_negative_result(self):
        selector.verify()
        self.assertFalse(self.rec["comparison"]["relocation_qualified"])
        self.assertEqual(len(self.rec["routes"]), 92)
        self.assertEqual(len(self.rec["linked"]), 30)

    def test_reject_wrong_table_or_rerouted_calls(self):
        offsets = list(self.offsets)
        offsets[42] = offsets[44]  # Same destination, distinct landing sites.
        with self.assertRaisesRegex(ValueError, "table destination"):
            selector.analyze(*self.args, self.target, offsets)
        for off in self.rec["linked"]:
            with self.subTest(offset=off):
                wrong = bytearray(self.target)
                wrong[int(off)] ^= 1
                with self.assertRaisesRegex(ValueError, "table reference|call binding"):
                    selector.analyze(*self.args, wrong, self.offsets)

    def test_reject_changed_arguments_inside_and_outside_schedule(self):
        for index, pattern in [(12, "asset field"), (52, "nested dispatch"), (40, "set destination")]:
            row = self.rec["routes"][index]
            wrong = bytearray(self.target)
            at = row["target"] - selector.BASE
            ins = selector.d.decode(self.target, 0)[at]
            wrong[at + ins.size - 1] ^= 1
            with self.subTest(index=index), self.assertRaisesRegex(ValueError, pattern):
                selector.analyze(*self.args, wrong, self.offsets)
        path = selector.walk(selector.d.decode(self.target, selector.BASE), self.rec["routes"][40]["target"])
        for store in path[1:7]:
            wrong = bytearray(self.target)
            wrong[store.address + store.size - selector.BASE - 4] ^= 1
            with self.assertRaisesRegex(ValueError, "transfer iterator"):
                selector.analyze(*self.args, wrong, self.offsets)



class ActionDispatchKeySelector115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-010-node115-key-selector', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _D(dict):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.walk(_D({1: object()}), True)
        with self.assertRaises(ValueError):
            tool.compile_object(_D({}))
        with self.assertRaises(ValueError):
            tool.verify(write=1)

