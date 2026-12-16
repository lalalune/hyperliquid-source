"""RE-010. HIP-3 liquidator transfer across all three switches."""
import importlib.util
import json
from pathlib import Path
import unittest
import os

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-010-node115-hip3-liquidator-transfer"
SPEC = importlib.util.spec_from_file_location("liquidator_transfer_115", HERE / "verify.py")
h = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(h)


class LiquidatorTransfer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.packet = json.loads((HERE / "records.json").read_text())
        cls.image = h.d.read_target(h.d.NODE.read_bytes())

    def test_native_pairs_and_negative_rebuilds(self):
        h.verify()
        records = self.packet["records"]
        self.assertEqual([(r["start"], r["source_bytes"], r["end"] - r["start"]) for r in records],
                         [(0x2c0cb20, 1542, 1636), (0x285e370, 282, 267), (0x2c675a0, 557, 550),
                          (0x5349b70, 282, 267), (0x55e7a80, 557, 550)])
        self.assertTrue(all(not r["comparison"]["relocation_qualified"] for r in records))
        self.assertEqual(sum(x["site_count"] for x in self.packet["checked_sites"].values()), 297)

    def test_every_linked_field(self):
        count = 0
        for r in self.packet["records"]:
            start = r["start"]
            target = h.function(self.image, start)
            for at in h.operands(target, start):
                changed = bytearray(target)
                changed[at] ^= 1
                with self.subTest(start=hex(start), at=at), self.assertRaisesRegex(ValueError, "operand"):
                    h.check_extent(r["family"], bytes(r["source_bytes"]), changed, start)
                count += 1
        self.assertEqual(count, 38)

    def test_predicate_corruption(self):
        start = 0x2c675a0
        body = h.function(self.image, start)
        ops = h.d.decode(body, start)
        for at in (0x2c67603, 0x2c6760d, 0x2c67611, 0x2c67615, 0x2c6761f, 0x2c67622, 0x2c67624):
            changed = bytearray(body)
            changed[at - start + ops[at].size - 1] ^= 1
            with self.subTest(at=hex(at)), self.assertRaises(ValueError):
                h.step_proof(h.d.decode(changed, start))

    def test_timed_calls_are_distinct(self):
        for a, b, nested in ((0x285e370, 0x5349b70, 0x2c675a0),
                             (0x2c675a0, 0x55e7a80, 0x2c3adf0)):
            with self.assertRaisesRegex(ValueError, "timed destination"):
                h.paired(self.image, a, b, {nested: nested})

    def test_predicate_and_quotient_boundaries(self):
        proof = self.packet["step_proof"]
        self.assertEqual(proof["inverse"], 1_953_125)
        mask = (1 << 64) - 1
        step = 1_000_000_000
        for k in (0, 1, 2, 999, 0xccccccccccccccc // step, mask // step, mask // step + 1):
            for delta in (-1, 0, 1):
                n = (k * step + delta) & mask
                product = (n * int(proof["multiplier"], 16)) & mask
                r = proof["rotate"]
                q = ((product >> r) | (product << (64-r))) & mask
                self.assertEqual(q < proof["quotient_limit"], n % step == 0)



class ActionDispatchHip3LiquidatorTransfer115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-010-node115-hip3-liquidator-transfer', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _S(str):
            pass
        class _B(bytes):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.operands(_B(b'\xc3'), True)
        with self.assertRaises(ValueError):
            tool.check_extent(_S('direct'), _B(b'\xc3'), _B(b'\xc3'), True)
        self.assertEqual(tool.operands(b'\xc3', 0), {})

