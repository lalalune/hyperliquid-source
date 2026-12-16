"""RE-010. Full handler extents, source relocations and linked operands."""
import importlib.util
import json
from pathlib import Path
import unittest
import os

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-010-node115-fallible-handlers"
SPEC = importlib.util.spec_from_file_location("fallible_handlers", HERE / "verify.py")
h = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(h)


class FallibleHandlers(unittest.TestCase):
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
                cls.samples[row["index"]] = (start, raw[pos:pos+size], node.read(size),
                                             row["relocations"], row["linked_operands"][-7]
                                             if row["index"] is not None else 0x2c33880)

    def test_all_entries_and_evm_guard(self):
        h.verify()
        self.assertEqual(set(self.samples), {14, 36, 37, 38, 39, 52, 62, 68, 75, 89, 91, None})
        self.assertEqual(sum(len(sample[1]) for sample in self.samples.values()), 15556)
        self.assertEqual(self.samples[75][-1], self.samples[None][0])
        self.assertEqual(self.samples[62][-1], self.samples[91][-1])
        self.assertEqual(self.samples[52][-1], 0x2bdbaa0)

    def test_masked_operands_are_checked_independently(self):
        for index, (start, body, target, fields, sink) in self.samples.items():
            for field in fields:
                with self.subTest(index=index, symbol=field["symbol"]):
                    bad = bytearray(target)
                    bad[field["offset"]] ^= 1
                    with self.assertRaisesRegex(ValueError, "linked operand"):
                        h.check(index, start, body, bad, fields, sink, {})
            wrong = [dict(f) for f in fields]
            wrong[0]["addend"] += 1
            with self.assertRaisesRegex(ValueError, "object relocation"):
                h.check(index, start, body, target, wrong, sink, {})

    def test_deposit_projection_and_reduction_flags(self):
        # Last displacement byte in each load, including the explicit zero
        # displacement of [rbp] in CDeposit2.
        for index, at, before, after in [(62, 0x343, 32, 0), (91, 0x343, 0, 32),
                                         (14, 0x13e, 54, 55), (36, 0x11a, 77, 78),
                                         (52, 0x116, 24, 16), (None, 0xa, 0xad, 0xac)]:
            with self.subTest(index=index):
                start, body, target, fields, sink = self.samples[index]
                self.assertEqual(body[at], before)
                changed = bytearray(body)
                changed[at] = after
                with self.assertRaisesRegex(ValueError, "non-relocation difference"):
                    h.check(index, start, changed, target, fields, sink, {})

    def test_distinct_sinks_and_shared_deposit(self):
        bindings = {}
        for index in (62, 91, 68, 75):
            h.check(index, *self.samples[index], bindings)
        start, body, target, fields, sink = self.samples[75]
        changed = [dict(f) for f in fields]
        changed[5]["symbol"] = self.samples[68][3][5]["symbol"]
        with self.assertRaisesRegex(ValueError, "inconsistent symbol"):
            h.check(75, start, body, target, changed, sink, bindings)



class ActionDispatchFallibleHandlers115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-010-node115-fallible-handlers', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.expected(True, True)
        with self.assertRaises(ValueError):
            tool.expected(None, True)
        self.assertEqual(tool.expected(None, 0x123), [('4send17h', 4, 0x123)])

