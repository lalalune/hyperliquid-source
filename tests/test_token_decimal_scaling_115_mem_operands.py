"""Exact put_mem/read_mem operand guard for tools/token_decimal_scaling_115.py."""
import importlib.util
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class IntSub(int):
    pass


def load():
    cpu = types.ModuleType("decimal_scaled_u64")
    cpu.U64 = (1 << 64) - 1
    cpu.STACK = 0x10000
    cpu.INPUT = 0x20000
    cpu.Machine = type("Machine", (), {})
    cpu.ToolError = type("ToolError", (Exception,), {})
    cpu.Done = type("Done", (Exception,), {})
    cpu.CALLER_SAVED = ()
    cpu.RETURN_MARK = 0
    cpu.Image = object
    for name in ("RAX", "RCX", "RDI", "RDX", "RSI", "RSP"):
        setattr(cpu, name, 0)
    saved = sys.modules.get("decimal_scaled_u64")
    sys.modules["decimal_scaled_u64"] = cpu
    try:
        spec = importlib.util.spec_from_file_location(
            "token_decimal_scaling_115",
            ROOT / "tools" / "token_decimal_scaling_115.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        if saved is None:
            sys.modules.pop("decimal_scaled_u64", None)
        else:
            sys.modules["decimal_scaled_u64"] = saved


class MemOperandTests(unittest.TestCase):
    def test_malformed_operands_refuse_cleanly(self):
        m = load()
        r = m.Recorder.__new__(m.Recorder)
        r.mem = {i: i for i in range(16)}
        bad_put = [(True, 0xAA, 2), (4, True, 2), (6, 1, True),
                   (IntSub(4), 1, 2), (4, IntSub(1), 2),
                   (4, 1, IntSub(2)), (-1, 1, 2), (4, 1, -1),
                   ("4", 1, 2), (4, "1", 2), (4, 1, 2.0)]
        for args in bad_put:
            with self.subTest(put=args):
                with self.assertRaises(ValueError):
                    r.put_mem(*args)
        self.assertEqual(r.mem, {i: i for i in range(16)})
        with self.assertRaises(OverflowError):
            r.put_mem(0x10, 1 << 64)
        bad_read = [(True, 2), (2, True), (IntSub(2), 2),
                    (2, IntSub(2)), (-1, 2), (2, -1),
                    ("2", 2), (2, 2.0)]
        for args in bad_read:
            with self.subTest(read=args):
                with self.assertRaises(ValueError):
                    r.read_mem(*args)
        r.put_mem(2, 0x1234, 2)
        self.assertEqual(r.read_mem(2, 2), 0x1234)
        self.assertEqual(r.read_mem(2, 0), 0)


if __name__ == "__main__":
    unittest.main()
