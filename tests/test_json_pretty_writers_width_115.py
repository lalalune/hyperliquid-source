import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

try:
    import decimal_scaled_u64  # noqa: F401
except ImportError:  # standalone run without the evaluator module
    core = types.ModuleType("decimal_scaled_u64")
    core.U64 = (1 << 64) - 1
    core.STACK = 0x100000

    class _E(Exception):
        pass

    core.Done = core.ToolError = _E
    core.Image = core.Machine = object
    sys.modules["decimal_scaled_u64"] = core

import json_pretty_writers_115 as t  # noqa: E402

ESC = t.CANON_ESCAPE
HEX = b"0123456789abcdef"
LUT = b"".join(b"%02d" % i for i in range(100))
U64 = (1 << 64) - 1


class NativeWidth(unittest.TestCase):
    def test_err_state_are_bytes(self):
        self.assertIsNone(t.ref_end(257, 0))       # err byte 1
        self.assertIsNone(t.ref_end(-255, 0))      # -255 & 0xFF == 1
        self.assertEqual(t.ref_end(0, 256), b"")   # state byte 0
        self.assertEqual(t.ref_end(256, 257), b"}")
        self.assertIsNone(t.ref_key(257, 1, b"  ", 1, b"k", ESC, HEX))
        self.assertEqual(t.ref_key(0, 257, b"  ", 0, b"k", ESC, HEX),
                         (b'\n"k"', 2))            # state byte 1 = first

    def test_depth_cur_are_qwords(self):
        self.assertEqual(t.ref_array(b"  ", 1 << 64, b"", LUT), (b"[]", 0, 0))
        self.assertIsNone(t.ref_array(b"  ", -1, b"", LUT))   # cur == U64
        self.assertIsNone(t.ref_close(b"", 1 << 64, 0))       # cur == 0
        self.assertIsNone(t.ref_begin(b"", -1, False, b"k", ESC, HEX))
        self.assertEqual(
            t.ref_key(0, 1, b"  ", 1 << 64, b"k", ESC, HEX), (b'\n"k"', 2))

    def test_has_and_digits_are_bytes(self):
        self.assertEqual(t.ref_close(b"  ", 1, 256), (b"}", 0))
        self.assertEqual(t.ref_close(b"  ", 2, 257), (b"\n  }", 1))
        self.assertEqual(t.ref_digits(256, LUT, t.NORMAL), b"0")
        self.assertEqual(t.ref_digits(511, LUT, t.NORMAL), b"255")
        for bad in (True, 1.0, "1"):
            with self.assertRaises(ValueError):
                t.ref_close(b"  ", 1, bad)

    def test_in_width_unchanged(self):
        self.assertEqual(t.ref_end(0, 0), b"")
        self.assertEqual(t.ref_end(0, 2), b"}")
        self.assertIsNone(t.ref_end(1, 0))
        self.assertEqual(t.ref_key(0, 1, b"  ", 1, b"k", ESC, HEX),
                         (b'\n  "k"', 2))
        self.assertEqual(t.ref_array(b"  ", 1, bytes([0, 255]), LUT)[1:], (1, 1))
        self.assertEqual(t.ref_close(b"  ", 1, 1), (b"\n}", 0))
        self.assertEqual(t.ref_digits(100, LUT, t.NORMAL), b"100")
        self.assertIsNotNone(t.ref_begin(b"  ", 0, False, b"k", ESC, HEX))


if __name__ == "__main__":
    unittest.main()
