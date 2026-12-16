import os
"""RE-010. Order preparation entry, clone and priority controls."""
from collections import Counter
import csv
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-010-node115-order-batch-handler"
SPEC = importlib.util.spec_from_file_location("order_batch_handler_115", HERE / "verify.py")
h = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(h)


class OrderBatchHandler(unittest.TestCase):
    def test_all_routes(self):
        h.verify()
        with (HERE / "paths.tsv").open() as f:
            rows = list(csv.DictReader(f, delimiter="\t"))
        self.assertEqual(Counter(int(r["callee_or_status"], 0) for r in rows),
                         {0x6e: 16, 0x108: 32, 0x2d417c0: 32, 0x2d40ae0: 16,
                          0x59308b0: 32, 0x592fd30: 16})
        self.assertEqual(sum(int(r["priority"]) != 0 for r in rows), 24)

    def test_store_lengths_and_share_stride(self):
        image = h.c.cpu.Image(bytearray(h.d.NODE.read_bytes()))
        # Offset 0x35 in the last word load, and shift 5 in the vector copy.
        for va, message in [(0x2e418f8, "row bytes"), (0x2e419a0, "share copy"),
                            (0x59d6968, "row bytes")]:
            start = 0x2e41890 if va < 0x3000000 else 0x59d68f0
            pos = image.file_offset(va) + image.fetch(va).size - 1
            image.data[pos] ^= 1
            image.cache.clear()
            try:
                with self.subTest(at=hex(va)), self.assertRaisesRegex(ValueError, message):
                    h.stage(image, start)
            finally:
                image.data[pos] ^= 1
                image.cache.clear()

    def test_range_tests_and_bid_selection(self):
        image = h.c.cpu.Image(bytearray(h.d.NODE.read_bytes()))
        for va, asset, expected in [
            (0x2c28f53, 100_000_000, (0x2d40ae0, 42)),
            (0x55619b2, 100_000_000, (0x592fd30, 42)),
            (0x2d4182b, 9999, (0x2d417c0, 42)),
            (0x2d40b43, 10_000, (0x2d40ae0, 42)),
        ]:
            start = 0x5561980 if va == 0x55619b2 else 0x2c28f20
            with self.subTest(at=hex(va)):
                self.assertEqual(h.drive(image, start, asset, 0, 3, 42), expected)
                pos = image.file_offset(va) + image.fetch(va).size - (4 if asset == 100_000_000 else 1)
                image.data[pos] ^= 1
                image.cache.clear()
                try:
                    self.assertNotEqual(h.drive(image, start, asset, 0, 3, 42), expected)
                finally:
                    image.data[pos] ^= 1
                    image.cache.clear()



class ActionDispatchOrderBatchHandler115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-010-node115-order-batch-handler', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.drive(object(), 0, True, 0, 0, 0)
        with self.assertRaises(ValueError):
            tool.verify(write=1)

