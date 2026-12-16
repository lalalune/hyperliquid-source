import os
"""RE-010. Two classifier bodies and both consumers in the admission loop."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-010-node115-admission-spot-classes"
SPEC = importlib.util.spec_from_file_location("spot_classes_115", HERE / "verify.py")
h = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(h)


class SpotClasses(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        packet = json.loads((HERE / "records.json").read_text())
        raw = bytes.fromhex((HERE / "rebuilt.hex").read_text())
        cls.samples = {}
        with h.d.NODE.open("rb") as node:
            for row in packet["records"]:
                start, pos = row["start"], row["source_offset"]
                size = row["end"] - start
                node.seek(row["file_offset"])
                cls.samples[row["name"]] = node.read(size), raw[pos:pos+size], row["relocations"]
            node.seek(0x2c206b0 - 4096)
            cls.consumer = node.read(980)
            node.seek(0x60a744)
            cls.table = node.read(20)
        cls.slots = {0x64e4ec8: 0x3c07600, 0x64e7a08: 0x3c49e70}

    def test_both_full_functions_and_calls(self):
        h.verify()
        self.assertEqual({n: len(t) for n, (t, _, _) in self.samples.items()},
                         {"class_token": 416, "class_pair": 462})
        h.check_consumer(self.consumer, self.table, self.slots)

    def test_linked_operands_and_object_addends(self):
        for name, (target, body, fields) in self.samples.items():
            for field in fields:
                with self.subTest(name=name, offset=field["offset"]):
                    changed = bytearray(target)
                    changed[field["offset"]] ^= 1
                    with self.assertRaisesRegex(ValueError, "linked operand"):
                        h.check_root(name, changed, body, fields)
            bad = [dict(f) for f in fields]
            bad[-1]["addend"] += 1
            with self.assertRaisesRegex(ValueError, "relocation"):
                h.check_root(name, target, body, bad)

    def test_row_stride_set_precedence_and_record_key(self):
        for name, offset, expected in [("class_pair", 0x1d, 5), ("class_token", 0x81, 1),
                                       ("class_token", 0xef, 16), ("class_token", 0x113, 0x98),
                                       ("class_token", 0x172, 2)]:
            with self.subTest(name=name, offset=offset):
                target, body, fields = self.samples[name]
                self.assertEqual(body[offset], expected)
                bad = bytearray(body)
                bad[offset] ^= 1
                with self.assertRaisesRegex(ValueError, "non-relocation difference"):
                    h.check_root(name, target, bad, fields)

    def test_wrong_slot_arm_or_class_branch(self):
        for slot in self.slots:
            wrong = dict(self.slots)
            wrong[slot] += 16
            with self.assertRaisesRegex(ValueError, "wrong classifier slot"):
                h.check_consumer(self.consumer, self.table, wrong)
        for i in range(5):
            table = bytearray(self.table)
            table[i*4] ^= 1
            with self.assertRaisesRegex(ValueError, "key table"):
                h.check_consumer(self.consumer, table, self.slots)
        for va in (0x2c207b2, 0x2c207b4, 0x2c207fb, 0x2c20808, 0x2c2081d):
            body = bytearray(self.consumer)
            body[va-h.CHECK] ^= 1
            with self.assertRaisesRegex(ValueError, "changed admission branch"):
                h.check_consumer(body, self.table, self.slots)



class ActionDispatchSpotClasses115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-010-node115-admission-spot-classes', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _S(str):
            pass
        class _B(bytes):
            pass
        class _L(list):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.check_root(_S('class_pair'), _B(b'\x00'), _B(b'\x00'), _L([]))
        with self.assertRaises(ValueError):
            tool.compile_roots(_S('/nonexistent'))
        with self.assertRaises(ValueError):
            tool.verify(write=1)

