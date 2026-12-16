"""RE-010. TWAP tag 4, duration checks, exact size and market guards."""
import os
from collections import Counter
import csv
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-010-node115-twap-order-handler"
SPEC = importlib.util.spec_from_file_location("twap_order_handler_115", HERE / "verify.py")
h = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(h)


class TwapOrderHandler(unittest.TestCase):
    def test_replay_and_status_counts(self):
        h.verify()
        with (HERE / "vectors.tsv").open() as f:
            rows = list(csv.DictReader(f, delimiter="\t"))
        self.assertEqual(len(rows), 264)
        self.assertEqual(Counter(int(r["status"]) for r in rows), {
            0x6a: 132, 0x1a2: 69, 0x62: 30, 0xdd: 12,
            0x75: 10, 0xd1: 8, 0x103: 2, 0x1d: 1,
        })
        for row in rows:
            if int(row["status"]) == 0xd1:
                self.assertEqual(row["minutes"], row["value"])

    def test_displacement_is_not_a_wildcard(self):
        image = h.d.read_target(h.d.NODE.read_bytes())
        with self.assertRaisesRegex(ValueError, "timed destination"):
            h.paired(image, 0x29414e0, 0x54363a0, {0x2c2e230: 0x2c2e230})
        with self.assertRaisesRegex(ValueError, "timed destination"):
            h.paired(image, 0x22e5c90, 0x57ca550, {0x29aea00: 0x593da30, 0x22e7f80: 0x5aed270},
                     [(0x22e5c90, 0x22e5d62)])

    def test_mutated_guard_immediates(self):
        o = h.oracle
        image = o.c.cpu.Image(bytearray(h.d.NODE.read_bytes()))
        # Modify a single operand byte of the in-memory image, with the
        # decoded instruction cache invalidated before and after each trial.
        for va, offset, function, args, expected in [
            (0x22e56c5, 3, o.perp, (1, 5, 1000, 5, 0, 0), (0x1a2, 1)),
            (0x22e5cb8, 3, o.spot, (1, 5, 1000, 5, 0, 0, 0), (0x1a2, 1)),
            (0x22e578f, 2, o.perp, (1, 5, 1000, 5, 0, 0), (0x1a2, 1)),
            (0x29aea3a, 2, o.spot, (1, 5, 1000, 5, 0, 0, 0), (0x1a2, 1)),
            (0x27538d0, 3, o.perp, (1, 5, 0, 5, 0, 1), (0x62, 0)),
            (0x22e7fd0, 3, o.spot, (1, 5, 1000, 5, 1, 0, 1), (0x103, 0)),
            (0x22e8112, 3, o.spot, (1, 5, 1000, 5, 0, 0, 1), (0x1d, 0)),
        ]:
            with self.subTest(va=hex(va)):
                self.assertEqual(function(image, *args), expected)
                pos = image.file_offset(va) + offset
                image.data[pos] ^= 1
                image.cache.clear()
                try:
                    self.assertNotEqual(function(image, *args), expected)
                finally:
                    image.data[pos] ^= 1
                    image.cache.clear()



class ActionDispatchTwapOrderHandler115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-010-node115-twap-order-handler', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _B(bytes):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.operands(_B(b'\xc3'), True)
        with self.assertRaises(ValueError):
            tool.verify(write=1)
        self.assertEqual(tool.operands(b'\xc3', 0), {})

