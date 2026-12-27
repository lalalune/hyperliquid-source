"""Tests for the strict-unpack-offset consolidation in tools/node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py.

struct.unpack_from counts a negative offset back from the end of the
buffer instead of raising, so a computed offset that underflows on
malformed input silently reads tail bytes. The tool now routes every
computed-offset unpack through _unpack_from_strict. The helper is
loaded by AST extraction so the test does not execute the tool's
module-level verifier setup.
"""
import ast
import pathlib
import struct
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py'


def load_helper():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "_unpack_from_strict":
            namespace = {}
            exec(compile(ast.Module(body=[node], type_ignores=[]), str(TOOL), "exec"), namespace)
            return namespace["_unpack_from_strict"]
    raise AssertionError("_unpack_from_strict helper not found in " + str(TOOL))


class UnpackFromStrictTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.unpack = staticmethod(load_helper())
        cls.buf = struct.pack("<IHH", 0x11223344, 7, 9)

    def test_positive_controls_unchanged(self):
        self.assertEqual(self.unpack("<I", self.buf, 0), (0x11223344,))
        self.assertEqual(self.unpack("<HH", self.buf, 4), (7, 9))
        self.assertEqual(self.unpack("<I", self.buf), (0x11223344,))
        self.assertEqual(self.unpack("<H", self.buf, offset=6), (9,))

    def test_negative_offset_refused_instead_of_wrapping(self):
        # struct.unpack_from("<H", buf, -2) would silently return (9,).
        with self.assertRaises(ValueError):
            self.unpack("<H", self.buf, -2)
        with self.assertRaises(ValueError):
            self.unpack("<I", self.buf, offset=-8)

    def test_bool_offset_refused(self):
        with self.assertRaises(TypeError):
            self.unpack("<H", self.buf, True)

    def test_out_of_bounds_still_struct_error(self):
        with self.assertRaises(struct.error):
            self.unpack("<I", self.buf, 6)

    def test_all_eligible_sites_wrapped(self):
        source = TOOL.read_text(encoding="utf-8")
        self.assertEqual(source.count("_unpack_from_strict("), 9)


if __name__ == "__main__":
    unittest.main()
