import os
"""RE-010 handler comparison controls using the stored offline Rust objects."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-single-key-handlers"
SPEC = importlib.util.spec_from_file_location("single_key_handlers", PACKET / "verify.py")
handlers = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(handlers)


class SingleKeyHandlers(unittest.TestCase):
    def test_registered_bodies_and_bindings(self):
        handlers.verify()
        packet = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(len({r["start"] for r in packet["records"]}), 11)
        self.assertEqual(packet["totals"], {
            "bytes": 13569, "raw_equal_bytes": 12855,
            "non_relocation_bytes": 12821, "relocation_bytes": 748,
        })

    def test_call_and_frame_corruption(self):
        packet = json.loads((PACKET / "records.json").read_text())
        raw = bytes.fromhex((PACKET / "rebuilt.hex").read_text())
        with handlers.d.NODE.open("rb") as node:
            for row in packet["records"]:
                index, start = row["index"], row["start"]
                n, offset = row["end"] - start, row["source_offset"]
                source = raw[offset:offset + n]
                node.seek(row["file_offset"])
                target = node.read(n)
                rel = row["relocations"]
                args = index, row["name"], start, source
                sink = row["linked_operands"][8]
                handlers.check(*args, target, rel, sink)
                with self.subTest(index=index):
                    # Stack allocation: an earlier build used 0x118 here.
                    damaged = bytearray(target)
                    self.assertEqual(damaged[13:17], bytes.fromhex("38010000"))
                    damaged[13] = 0x18
                    with self.assertRaisesRegex(ValueError, "non-relocation"):
                        handlers.check(*args, damaged, rel, sink)
                    # Check the insert, both checks, sink, data, cleanup and resume.
                    for slot in [5, 6, 7, 8, 10, 14, 15]:
                        wrong = bytearray(target)
                        wrong[rel[slot]["offset"]] ^= 1
                        with self.assertRaisesRegex(ValueError, "linked operand"):
                            handlers.check(*args, wrong, rel, sink)
                    renamed = [dict(r) for r in rel]
                    renamed[5]["symbol"] = rel[8]["symbol"]
                    with self.assertRaisesRegex(ValueError, "object relocation"):
                        handlers.check(*args, target, renamed, sink)



class ActionDispatchSingleKey115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-010-node115-single-key-handlers', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _S(str):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.destinations(True, True)
        with self.assertRaises(ValueError):
            tool.compile_handlers(_S('/nonexistent'))
        self.assertEqual(tool.destinations(32, 0x123)[8], 0x123)

