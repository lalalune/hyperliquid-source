import os
"""RE-010. Check reduction flags and reject altered call, table and length evidence."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-010-node115-reduction-classifier"
SPEC = importlib.util.spec_from_file_location("reduction_verify_115", HERE / "verify.py")
h = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(h)


class Reduction(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = h.d.read_target(h.d.NODE.read_bytes())
        cls.packet = json.loads((HERE / "records.json").read_text())
        cls.raw = bytes.fromhex((HERE / "rebuilt.hex").read_text())
        cls.target = h.body(cls.image, h.o.BATCH)
        cls.fields = cls.packet["records"][0]["relocations"]

    def test_predicate_routes(self):
        h.verify()
        rows = self.packet["traces"]
        self.assertEqual({x[0] for x in rows}, set(range(226)))
        self.assertEqual(sum(x[6] for x in rows), 3)
        for tag, depth, count, first_false, result, reads, drops in rows:
            if count == 10001 and tag == 136:
                self.assertEqual((result, reads, drops), (1, 0, 1))
            elif count == 10001 and tag == 148:
                self.assertEqual((result, reads, drops),
                                 (int(first_false == -1), 1 if first_false == 0 else 10001, 0))
        self.assertEqual(len(self.packet["coverage"]["0x41d5cb0"]["visited"]), 23)

    def test_table_order_is_binding(self):
        old = json.loads(h.PRIOR.read_text())
        table = old["classifier_rust_offsets"]
        table[12], table[36] = table[36], table[12]
        ops = h.d.decode(h.body(self.image, h.o.CLASSIFY), h.o.CLASSIFY)
        with self.assertRaisesRegex(ValueError, "table entries"):
            h.routing(self.image, ops, old)

    def test_call_and_field_corruption(self):
        for delta in [dict(offset=25), dict(kind=2), dict(addend=0), dict(symbol="foreign")]:
            with self.assertRaisesRegex(ValueError, "drop relocation"):
                h.compare(self.target, self.raw, [{**self.fields[0], **delta}])
        corrupt = bytearray(self.target)
        corrupt[26] ^= 1
        with self.assertRaisesRegex(ValueError, "drop target"):
            h.compare(bytes(corrupt), self.raw, self.fields)

    def test_length_error_and_row_corruption(self):
        for offset in (10, 14, 20, 30, 79, 84):
            corrupt = bytearray(self.raw)
            corrupt[offset] ^= 1
            with self.assertRaisesRegex(ValueError, "non-relocation mismatch"):
                h.compare(self.target, bytes(corrupt), self.fields)
        with self.assertRaisesRegex(ValueError, "batch extent"):
            h.compare(self.target, self.raw[:-1], self.fields)



class ActionDispatchReduction115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-010-node115-reduction-classifier', 'verify.py'))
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
            tool.load(_S('x'), _S('/nonexistent'))
        with self.assertRaises(ValueError):
            tool.compare(_B(b'\x00' * 91), _B(b'\x00' * 91), _L([{}]))
        with self.assertRaises(ValueError):
            tool.verify(write=1)

