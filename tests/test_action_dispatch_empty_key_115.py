"""Negative controls on the #115 empty-key wrapper and inner-handler comparisons."""
import importlib.util
import json
from pathlib import Path
import unittest
import os

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-empty-key-handlers"
SPEC = importlib.util.spec_from_file_location("empty_key_handlers", PACKET / "verify.py")
handlers = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(handlers)


class EmptyKeyHandlers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.packet = json.loads((PACKET / "records.json").read_text())
        cls.raw = bytes.fromhex((PACKET / "rebuilt.hex").read_text())

    def bodies(self):
        with handlers.d.NODE.open("rb") as node:
            for row in self.packet["records"]:
                start, offset = row["start"], row["source_offset"]
                size = row["end"] - start
                node.seek(row["file_offset"])
                yield row["name"], start, self.raw[offset:offset+size], node.read(size), row["relocations"]

    def test_exact_boundaries_and_bindings(self):
        handlers.verify()
        self.assertEqual(len({r["start"] for r in self.packet["records"]}), 8)
        self.assertEqual(self.packet["totals"], {
            "bytes": 7253, "raw_equal_bytes": 6931,
            "non_relocation_bytes": 6905, "relocation_bytes": 348,
        })

    def test_every_reference_is_bound(self):
        for name, start, source, target, rel in self.bodies():
            for item in rel:
                with self.subTest(root=name, symbol=item["symbol"]):
                    wrong = bytearray(target)
                    wrong[item["offset"]] ^= 1
                    with self.assertRaisesRegex(ValueError, "linked operand"):
                        handlers.check(name, start, source, wrong, rel)
            with self.assertRaisesRegex(ValueError, "object relocation"):
                renamed = [dict(r) for r in rel]
                renamed[0]["symbol"] = "wrong"
                handlers.check(name, start, source, target, renamed)
            with self.assertRaisesRegex(ValueError, "function size"):
                handlers.check(name, start, source[:-1], target, rel)

    def test_argument_width_mode_and_fee_constant(self):
        expected = {
            "spot_user": ("movzx", "esi, bpl"),
            "agent_set": ("movzx", "r8d, bpl"),
            "inner_set": ("movzx", "r8d, byte ptr [rsi]"),
            "agent_enable": ("mov", "r8d, 2"),
            "inner_enable": ("mov", "r8d, 2"),
            "reassess_fees": ("cmp", "byte ptr [r14 + 0xb9a], 3"),
        }
        for name, start, source, target, rel in self.bodies():
            if name not in expected:
                continue
            with self.subTest(root=name):
                pattern = expected.pop(name)
                ins, = (i for i in handlers.d.decode(target, start).values()
                        if (i.mnemonic, i.op_str) == pattern)
                wrong = bytearray(target)
                # Switch the byte load to a word load or change the immediate.
                pos = ins.address - start
                if ins.mnemonic == "movzx":
                    wrong[pos + ins.bytes.index(0xb6)] = 0xb7
                else:
                    wrong[pos + ins.size - 1] ^= 1
                with self.assertRaisesRegex(ValueError, "non-relocation"):
                    handlers.check(name, start, source, wrong, rel)
        self.assertFalse(expected)
        words = bytearray.fromhex(self.packet["fee_bytes"])
        words[-1] ^= 1
        with self.assertRaisesRegex(ValueError, "reassessment data"):
            handlers.check_fee(words)



class ActionDispatchEmptyKey115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-010-node115-empty-key-handlers', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _S(str):
            pass
        class _B(bytes):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.bindings(_S(next(iter(tool.ROOTS))))
        with self.assertRaises(ValueError):
            tool.check_fee(_B(tool.FEE_WORDS))
        with self.assertRaises(ValueError):
            tool.compile_handlers(_S('/nonexistent'))
        self.assertIsNone(tool.check_fee(tool.FEE_WORDS))

