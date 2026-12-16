import os
"""RE-010. Margin and leverage handlers, including both strict top-up traces."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-010-node115-margin-handlers"
SPEC = importlib.util.spec_from_file_location("margin_handlers_115", HERE / "verify.py")
h = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(h)


class MarginHandlers(unittest.TestCase):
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
        self.assertEqual(sum(r["non_relocation_bytes"] for r in credited), 1314)
        self.assertEqual({v for k, v in bindings.items() if "6margin17h" in k},
                         {0x2c2d6f0, 0x556b3a0})
        self.assertEqual({v for k, v in bindings.items() if "8leverage17h" in k},
                         {0x2c2cf50, 0x556ab20})
        for va in (0x285e890, 0x51533e0):
            row = results[va]
            self.assertEqual(row["status"], "extent-mismatch")
            self.assertEqual((row["source_bytes"], row["target_bytes"]), (669, 668))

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
        self.assertEqual(count, 18)

    def test_paired_bodies_have_separate_exchange_symbols(self):
        for direct, timed in [(0x25c0200, 0x514dac0), (0x285e890, 0x51533e0), (0x25bfd90, 0x514bb70)]:
            *sample, fields = self.samples[timed]
            self.assertEqual(sample[4], self.samples[direct][4])
            shared = self.samples[direct][-1][:-1]
            # The two rlibs share the resolver symbols. The compiler emits
            # separate local drop glue with distinct symbol hash suffixes.
            for left, right in zip(shared, fields[:-1], strict=True):
                if "drop_in_place" in left["symbol"]:
                    for label in (left, right):
                        self.assertIn("drop_in_place$LT$resolver..ActionError$GT$", label["symbol"])
                    self.assertEqual(left | {"symbol": right["symbol"]}, right)
                else:
                    self.assertEqual(left, right)
            changed = fields[:-1] + [self.samples[direct][-1][-1]]
            with self.assertRaisesRegex(ValueError, "object relocation"):
                h.check(*sample, changed, {})

    def test_changed_limit_class_and_leverage_field(self):
        for va, pos in [(0x25c0200, 0x25c02cb+2), (0x25c0200, 0x25c024d+4),
                        (0x25bfd90, 0x25bfdad+4), (0x25bfd90, 0x25bfde2+4)]:
            with self.subTest(va=hex(pos)):
                *head, body, target, fields = self.samples[va]
                changed = bytearray(body)
                changed[pos-va] ^= 1
                with self.assertRaisesRegex(ValueError, "non-relocation difference"):
                    h.check(*head, changed, target, fields, {})

    def test_top_up_arguments_error_legs_and_limit(self):
        # Mutate the in-memory input to the interpreter only.
        image = h.oracle.c.cpu.Image(h.d.NODE.read_bytes())
        image.data = bytearray(image.data)
        for addr, byte, branch in [(0x285e957, 3, 5), (0x285e8dd, 4, 1),
                                   (0x285e9b0, 4, 8), (0x285ea13, 4, 2),
                                   (0x285e992, 5, 8)]:
            with self.subTest(va=hex(addr)):
                pos = image.text_off + addr - image.text_va + byte
                image.data[pos] ^= 1
                with self.assertRaisesRegex(ValueError, "wrong top-up"):
                    h.oracle.probe(image, 0x285e890, 0x2c2f930, h.oracle.CASES[branch])
                image.data[pos] ^= 1



class ActionDispatchMarginHandlers115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-010-node115-margin-handlers', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _B(bytes):
            pass
        class _D(dict):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.operands(_B(b'\xc3'), True)
        with self.assertRaises(ValueError):
            tool.slots(_D({}))
        with self.assertRaises(ValueError):
            tool.verify(write=1)
        self.assertEqual(tool.operands(b'\xc3', 0), {})
        self.assertEqual(len(tool.expected('margin', 'direct', 38)), 5)

