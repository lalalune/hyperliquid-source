import os
"""RE-010. Single order modification and TWAP cancellation."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-010-node115-single-order-handlers"
SPEC = importlib.util.spec_from_file_location("single_order_handlers_115", HERE / "verify.py")
h = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(h)


class SingleOrderHandlers(unittest.TestCase):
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
                cls.samples[start] = (row["crate"], row["family"], row["index"], start,
                                      raw[pos:pos+row["source_bytes"]],
                                      node.read(size), row["relocations"])


    def test_complete_direct_and_timed_bodies(self):
        h.verify()
        bindings = {}
        self.assertEqual(len(self.samples), 6)
        results = {va: h.check(*sample, bindings) for va, sample in self.samples.items()}
        credited = [r for r in results.values() if r["relocation_qualified"]]
        self.assertEqual(len(credited), 4)
        self.assertEqual(sum(r["non_relocation_bytes"] for r in credited), 1216)
        self.assertEqual({v for k, v in bindings.items() if "5apply17h" in k},
                         {0x2c26ca0, 0x555d440})
        self.assertEqual({v for k, v in bindings.items() if "6cancel17h" in k},
                         {0x2c2f020, 0x556eb10})
        for va, src, dst, count in [(0x2c09ff0, 1566, 1568, 186), (0x2c0a610, 1338, 1335, 146)]:
            row = results[va]
            self.assertEqual(row["status"], "extent-mismatch")
            self.assertEqual((row["source_bytes"], row["target_bytes"]), (src, dst))
            self.assertEqual(row["prefix_instructions"], count)

    def test_every_linked_operand(self):
        count = 0
        for crate, family, index, start, body, target, fields in self.samples.values():
            for pos in h.operands(target, start):
                with self.subTest(va=hex(start), pos=pos):
                    changed = bytearray(target)
                    changed[pos] ^= 1
                    with self.assertRaisesRegex(ValueError, "linked operand"):
                        h.check(crate, family, index, start, body, changed, fields, {})
                    count += 1
        self.assertEqual(count, 35)

    def test_shared_market_resolver_and_separate_core_symbols(self):
        for direct, timed in [(0x2939d00, 0x52087b0), (0x2a2fb70, 0x543aae0)]:
            *sample, fields = self.samples[timed]
            self.assertEqual(sample[4], self.samples[direct][4])
            for pos, field in enumerate(fields):
                changed = fields.copy()
                changed[pos] = self.samples[direct][-1][pos]
                if direct == 0x2a2fb70 and pos == 0:
                    self.assertEqual(changed[pos], field)
                else:
                    with self.assertRaisesRegex(ValueError, "object relocation"):
                        h.check(*sample, changed, {})

    def test_central_reduction_mode_order_and_id(self):
        for va, pos, error in [(0x2c09ff0, 0x2c0a101+4, "prefix operand"),
                               (0x2c09ff0, 0x2c0a36a+4, "modify inputs"),
                               (0x2c09ff0, 0x2c0a36f+3, "modify inputs"),
                               (0x2c0a610, 0x2c0a83a+2, "prefix operand"),
                               (0x2c0a610, 0x2c0a8c8+2, "prefix operand")]:
            with self.subTest(va=hex(pos)):
                *head, body, target, fields = self.samples[va]
                changed = bytearray(target)
                changed[pos-va] ^= 1
                with self.assertRaisesRegex(ValueError, error):
                    h.check(*head, body, changed, fields, {})

    def test_complete_result_copies_and_limits_cannot_be_masked(self):
        for va, pos in [(0x2939d00, 0x2939d0b+4), (0x52087b0, 0x5208811+1),
                        (0x2a2fb70, 0x2a2fbb7+2), (0x543aae0, 0x543abb2+2)]:
            with self.subTest(va=hex(pos)):
                *head, body, target, fields = self.samples[va]
                changed = bytearray(body)
                changed[pos-va] ^= 1
                with self.assertRaisesRegex(ValueError, "non-relocation difference"):
                    h.check(*head, changed, target, fields, {})



class ActionDispatchSingleOrderHandlers115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-010-node115-single-order-handlers', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _S(str):
            pass
        class _B(bytes):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.expected(_S('x'), _S('central'), True)
        with self.assertRaises(ValueError):
            tool.operands(_B(b'\xc3'), True)
        self.assertEqual(tool.operands(b'\xc3', 0), {})

